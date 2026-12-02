// knxd's configuration file -> IniData::parse (inih tokenizer + section and
// key storage), then the typed lookups the daemon does and a write-back.
#include <cstdint>
#include <cstddef>
#include <sstream>
#include <string>
#include "inifile.h"

static bool unseen(void *, const IniSection &, const std::string &, const std::string &)
{
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  std::istringstream in(std::string(reinterpret_cast<const char *>(data), size));
  IniData d;
  if (d.parse(in) != 0)
    return 0;
  IniSectionPtr &main = d["main"];
  std::string drivers = main->value("connections", "");
  int port = main->value("port", 6720);
  bool b = main->value("systemd", false);
  double f = main->value("timeout", 1.5);
  IniSectionPtr sub = main->sub("debug");
  if (sub)
    sub->value("error-level", "");
  std::ostringstream out;
  d.write(out);
  d.list_unseen(unseen, nullptr);
  (void)drivers; (void)port; (void)b; (void)f;
  return 0;
}
