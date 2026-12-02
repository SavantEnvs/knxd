// Transport and application layer PDUs -> TPDU::fromPacket / APDU::fromPacket,
// then Decode and ToPacket. Byte 0: address type (bit 0) + whether to start at
// the APDU (bit 1); bytes 1-2: destination address; the rest is the PDU.
#include <cstdint>
#include <cstddef>
#include "tpdu.h"
#include "apdu.h"
#include "fuzz_trace.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 3)
    return -1;
  TracePtr tr = fuzz_trace();
  EIB_AddrType at = (data[0] & 1) ? GroupAddress : IndividualAddress;
  eibaddr_t dest = (data[1] << 8) | data[2];
  CArray c(data + 3, size - 3);
  if (data[0] & 2)
    {
      APDUPtr a = APDU::fromPacket(c, tr);
      if (a)
        {
          std::string s = a->Decode(tr);
          CArray o = a->ToPacket();
          (void)s; (void)o;
        }
      return 0;
    }
  TPDUPtr t = TPDU::fromPacket(at, dest, c, tr);
  if (t)
    {
      std::string s = t->Decode(tr);
      CArray o = t->ToPacket();
      (void)s; (void)o;
    }
  return 0;
}
