// pch.h: Precompiled header file.

#ifndef PCH_H
#define PCH_H

// Force ITERATOR_DEBUG_LEVEL to 0 to match Keystone (Release CRT).
// Must be set BEFORE any STL headers are included.
#define _HAS_ITERATOR_DEBUGGING 0
#define _ITERATOR_DEBUG_LEVEL 0

#include "framework.h"

#endif //PCH_H
