// Raw TP1 busmonitor frame -> L_Busmon_PDU::Decode, exactly as the daemon's
// busmonitor client does (busmonitor.cpp), plus CM_TP1_to_L_Data and the
// L_Data -> TPDU -> APDU decode / re-encode chain it feeds.
#include <cstdint>
#include <cstddef>
#include "lpdu.h"
#include "cm_tp1.h"
#include "fuzz_trace.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  TracePtr tr = fuzz_trace();
  L_Busmon_PDU p;
  p.lpdu.set(data, size);
  std::string s = p.Decode(tr);

  LDataPtr l = CM_TP1_to_L_Data(p.lpdu, tr);
  if (l)
    {
      s += l->Decode(tr);
      CArray out = L_Data_to_CM_TP1(l);
      (void)out;
    }
  return 0;
}
