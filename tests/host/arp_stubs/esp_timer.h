#pragma once
#include <cstdint>
inline uint64_t arpNowMs = 1000;
inline int64_t esp_timer_get_time() { return static_cast<int64_t>(arpNowMs * 1000); }
