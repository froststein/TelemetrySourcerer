#pragma once

#include "Diagnostics.h"

namespace telemetry {

// Read-only metadata returned by Service Control Manager and Filter Manager.
// These inventories do not enumerate internal kernel callback addresses.
Report CollectDrivers();
Report CollectMinifilters();

}  // namespace telemetry
