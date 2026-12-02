// Shared setup for the knxd decoder harnesses: one Trace, built the way the
// daemon builds them (from an ini section). Its trace mask stays 0 and its
// error level is lowered to fatal, so nothing is printed per input; the Trace
// is otherwise read-only across inputs.
#pragma once
#include "trace.h"
#include "inifile.h"

static TracePtr fuzz_trace()
{
  static IniData *ini = new IniData();
  static TracePtr tr;
  if (!tr)
    {
      IniSectionPtr &s = (*ini)["fuzz"];
      tr = TracePtr(new Trace(s, "fuzz"));
      tr->SetTraceLevel(0);
      tr->SetErrorLevel(LEVEL_FATAL);
    }
  return tr;
}
