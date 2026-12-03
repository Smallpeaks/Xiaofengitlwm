/*
 * Copyright © 2026 Xiaofeng. All rights reserved.
 * Created by Xiaofeng on 2026/11/8.
 *
 * Automatic AX210/BE200 model policy. This file contains no IOKit dependency
 * so the exact shipping policy can be exercised by host-side regression tests.
 */
#ifndef ItlDeviceControl_h
#define ItlDeviceControl_h

namespace ItlDeviceControl {

enum class Model {
    Other,
    AX210,
    BE200,
};

inline Model detectModel(unsigned device)
{
    switch (device) {
    case 0x2725:
        return Model::AX210;
    case 0x272b:
    case 0xa840:
    case 0x7740:
    case 0x4d40:
        return Model::BE200;
    default:
        return Model::Other;
    }
}

inline const char *modelName(Model model)
{
    switch (model) {
    case Model::AX210:
        return "Intel Wi-Fi 6E AX210 (Wi-Fi 6+)";
    case Model::BE200:
        return "Intel Wi-Fi 7 BE200";
    default:
        return "Intel Wireless Card";
    }
}

inline bool modelAllowed(Model model, bool masterEnabled,
    bool ax210Enabled, bool be200Enabled)
{
    if (!masterEnabled)
        return false;
    switch (model) {
    case Model::AX210:
        return ax210Enabled;
    case Model::BE200:
        return be200Enabled;
    default:
        return true;
    }
}

} // namespace ItlDeviceControl

#endif /* ItlDeviceControl_h */
