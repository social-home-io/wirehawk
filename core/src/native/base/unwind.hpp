// wirehawk core: thread cancellation (forced unwind) support.
#pragma once

#include <cstddef>  // pulls in <features.h> (defines __GLIBC__) on glibc

// On glibc, pthread_exit()/pthread_cancel() unwind the exiting thread with a
// special exception, abi::__forced_unwind. A catch (...) that swallows it
// aborts the process ("FATAL: exception not rethrown"), and so does a
// noexcept frame on the way. CPython 3.12/3.13 pthread_exit() any native
// thread that tries to take the GIL once interpreter finalization started.
//
// Put WH_RETHROW_FORCED_UNWIND before every catch (...) on a thread that may
// end up there:  try { ... } WH_RETHROW_FORCED_UNWIND catch (...) { ... }
#if defined(__GLIBC__)
#include <cxxabi.h>
#define WH_RETHROW_FORCED_UNWIND  \
  catch (abi::__forced_unwind&) { \
    throw;                        \
  }
#else
#define WH_RETHROW_FORCED_UNWIND
#endif
