#pragma once

#include "Diagnostics.h"

namespace telemetry {
// Read-only inventory of accessible ETW sessions and provider associations.
Report CollectEtw();
}
