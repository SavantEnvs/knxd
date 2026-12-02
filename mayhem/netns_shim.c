/* Test-environment shim for mayhem/test.sh ONLY (LD_PRELOADed into the knxd under test; never
 * linked into a fuzz target). rlenv's grader runs the suite with no network (docker
 * --network none: only `lo`, no default or multicast route). There, the KNXnet/IP server's
 * source-address lookup for its multicast group (a netlink RTM_GETROUTE in
 * src/libserver/ipsupport.cpp:GetSourceAddress) gets ENETUNREACH and the server aborts at setup,
 * and joining the group (IP_ADD_MEMBERSHIP) fails with ENODEV. The integration suite exercises
 * tunnelling over unicast UDP/TCP/unix sockets on loopback and never needs multicast delivery, so:
 *  - an RTM_GETROUTE that the kernel answers with an error is re-asked for 127.0.0.1, so the
 *    answer (prefsrc 127.0.0.1) still comes from the kernel;
 *  - a multicast membership change failing with ENODEV is reported as done.
 * Every other call is passed through untouched. On a host with a network, nothing is changed. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAXFD 4096
static unsigned char is_rtnl[MAXFD];
static unsigned char last_req[MAXFD][256];
static size_t last_len[MAXFD];

#define REAL(ret, name, ...) \
  static ret (*real_##name)(__VA_ARGS__); \
  if (!real_##name) real_##name = (ret (*)(__VA_ARGS__))dlsym(RTLD_NEXT, #name)

int socket(int domain, int type, int protocol) {
  REAL(int, socket, int, int, int);
  int fd = real_socket(domain, type, protocol);
  if (fd >= 0 && fd < MAXFD)
    is_rtnl[fd] = (domain == PF_NETLINK && protocol == NETLINK_ROUTE);
  return fd;
}

int close(int fd) {
  REAL(int, close, int);
  if (fd >= 0 && fd < MAXFD) is_rtnl[fd] = 0;
  return real_close(fd);
}

ssize_t write(int fd, const void *buf, size_t n) {
  REAL(ssize_t, write, int, const void *, size_t);
  if (fd >= 0 && fd < MAXFD && is_rtnl[fd] && n <= sizeof last_req[fd]) {
    memcpy(last_req[fd], buf, n);
    last_len[fd] = n;
  }
  return real_write(fd, buf, n);
}

ssize_t read(int fd, void *buf, size_t n) {
  REAL(ssize_t, read, int, void *, size_t);
  REAL(ssize_t, write, int, const void *, size_t);
  ssize_t r = real_read(fd, buf, n);
  if (!(fd >= 0 && fd < MAXFD && is_rtnl[fd] && r >= (ssize_t)sizeof(struct nlmsghdr)))
    return r;
  struct nlmsghdr *req = (struct nlmsghdr *)last_req[fd];
  if (last_len[fd] < NLMSG_SPACE(sizeof(struct rtmsg)) || req->nlmsg_type != RTM_GETROUTE ||
      ((struct nlmsghdr *)buf)->nlmsg_type != NLMSG_ERROR)
    return r;
  int len = (int)last_len[fd] - NLMSG_SPACE(sizeof(struct rtmsg));
  struct rtattr *a = (struct rtattr *)(last_req[fd] + NLMSG_SPACE(sizeof(struct rtmsg)));
  int patched = 0;
  for (; RTA_OK(a, len); a = RTA_NEXT(a, len))
    if (a->rta_type == RTA_DST && RTA_PAYLOAD(a) == 4) {
      in_addr_t lo = htonl(INADDR_LOOPBACK);
      memcpy(RTA_DATA(a), &lo, 4);
      patched = 1;
    }
  if (!patched || real_write(fd, last_req[fd], last_len[fd]) < 0)
    return r;
  return real_read(fd, buf, n);
}

int setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen) {
  REAL(int, setsockopt, int, int, int, const void *, socklen_t);
  int rc = real_setsockopt(fd, level, optname, optval, optlen);
  if (rc == -1 && level == IPPROTO_IP && errno == ENODEV &&
      (optname == IP_ADD_MEMBERSHIP || optname == IP_DROP_MEMBERSHIP)) {
    errno = 0;
    return 0;
  }
  return rc;
}
