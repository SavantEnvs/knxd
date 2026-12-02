// KNXnet/IP datagram -> EIBNetIPPacket::fromPacket and every parseEIBnet_*
// service parser the KNXnet/IP server and clients use; tunnel / routing
// payloads continue into the cEMI decoder, as the daemon does.
#include <cstdint>
#include <cstddef>
#include <cstring>
#include "eibnetip.h"
#include "emi.h"
#include "fuzz_trace.h"

static void cemi(const CArray &c, TracePtr tr)
{
  LDataPtr l = CEMI_to_L_Data(c, tr);
  if (l)
    {
      std::string s = l->Decode(tr);
      (void)s;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  TracePtr tr = fuzz_trace();
  struct sockaddr_in src;
  memset(&src, 0, sizeof(src));
  CArray c(data, size);
  HostProtocolCode proto = (size && (data[size - 1] & 1)) ? IPV4_TCP : IPV4_UDP;
  EIBNetIPPacket *p = EIBNetIPPacket::fromPacket(c, src, proto);
  if (!p)
    return 0;
  CArray back = p->ToPacket();
  (void)back;

  { EIBnet_SearchRequest r; parseEIBnet_SearchRequest(*p, r); }
  { EIBnet_SearchResponse r; parseEIBnet_SearchResponse(*p, r); }
  { EIBnet_DescriptionRequest r; parseEIBnet_DescriptionRequest(*p, r); }
  { EIBnet_DescriptionResponse r; parseEIBnet_DescriptionResponse(*p, r); }
  { EIBnet_ConnectRequest r; parseEIBnet_ConnectRequest(*p, r); }
  { EIBnet_ConnectResponse r; parseEIBnet_ConnectResponse(*p, r); }
  { EIBnet_ConnectionStateRequest r; parseEIBnet_ConnectionStateRequest(*p, r); }
  { EIBnet_ConnectionStateResponse r; parseEIBnet_ConnectionStateResponse(*p, r); }
  { EIBnet_DisconnectRequest r; parseEIBnet_DisconnectRequest(*p, r); }
  { EIBnet_DisconnectResponse r; parseEIBnet_DisconnectResponse(*p, r); }
  { EIBnet_ConfigRequest r; if (parseEIBnet_ConfigRequest(*p, r) == 0) cemi(r.CEMI, tr); }
  { EIBnet_ConfigACK r; parseEIBnet_ConfigACK(*p, r); }
  { EIBnet_TunnelRequest r; if (parseEIBnet_TunnelRequest(*p, r) == 0) cemi(r.CEMI, tr); }
  { EIBnet_TunnelACK r; parseEIBnet_TunnelACK(*p, r); }
  // Routing indications carry cEMI directly; the server hands them to CEMI_to_L_Data
  // (eibnetserver.cpp, ROUTING_INDICATION branch).
  if (p->service == ROUTING_INDICATION)
    cemi(p->data, tr);
  delete p;
  return 0;
}
