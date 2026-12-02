// cEMI / EMI frames (USB, tunnel and serial backends) -> CEMI_to_L_Data,
// EMI_to_L_Data, CEMI_to_Busmonitor, then decode and re-encode the result.
// The first byte selects the decoder; the rest is the frame.
#include <cstdint>
#include <cstddef>
#include "emi.h"
#include "cm_tp1.h"
#include "fuzz_trace.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 1)
    return -1;
  TracePtr tr = fuzz_trace();
  uint8_t sel = data[0] % 3;
  CArray c(data + 1, size - 1);
  if (sel == 2)
    {
      LBusmonPtr b = CEMI_to_Busmonitor(c, nullptr);
      if (b)
        {
          std::string s = b->Decode(tr);
          CArray o = Busmonitor_to_CEMI(0x2B, b, 1);
          (void)s; (void)o;
        }
      return 0;
    }
  LDataPtr l = sel ? EMI_to_L_Data(c, tr) : CEMI_to_L_Data(c, tr);
  if (l)
    {
      std::string s = l->Decode(tr);
      CArray a = L_Data_ToCEMI(0x29, l);
      CArray b = L_Data_ToEMI(0x29, l);
      CArray t = L_Data_to_CM_TP1(l);
      (void)s; (void)a; (void)b; (void)t;
    }
  return 0;
}
