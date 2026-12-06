## Xiaofengitlwm 

---

## 一、总体说明

本工程是 Intel 无线网卡在 macOS 上的内核态驱动（基于 iwlwifi / iwl 固件协议），提供两套 kext 形态：


驱动按硬件家族分三层硬件抽象（HAL）：

| HAL 目录 | 覆盖家族 | 代表网卡 |
| --- | --- | --- |
| `Xiaofengitlwmitlwm/hal_iwx/` | 现代 iwx（Qu / So / SnJ / Ma / QnJ / GL / BZ） | AX200/AX201/AX210/AX211/AX411、BE200/BE201 |
| `Xiaofengitlwmitlwm/hal_iwm/` | AC 家族 | 7260 / 7265 / 8265 / 9260 / 9560 / 9461 / 9462 等 |
| `Xiaofengitlwm/hal_iwn/` | 老 N 家族 | 4965 / 5100 / 5300 / 6235 等 |

---

## 二、源码结构

工程根目录：

| 路径 | 内容 |
| --- | --- |
| `itlwm/itlwm.cpp` / `itlwm.hpp` | 驱动主入口：PCI 匹配、attach/detach、用户客户端挂载、通用功能标志（HT/VHT/HE 等） |
| `itlwm/pm.cpp` | 电源管理：站点电源保存、唤醒、待机相关流程 |
| `itlwm/ItlNetworkUserClient.cpp/.hpp` | 内核态用户客户端（UserClient）接口 |
| `itlwm/hal_iwx/` | 现代家族硬件抽象，9 个文件：`ItlIwx.cpp`（主流程/命令/扫描/速率/TLC）、`ItlIwxApi86.cpp`（API86 路径）、`ItlIwxMld.cpp`（MLD/EMLSR）、`iwx_be_config.h`（BE 家族固件候选与 ABI 兼容校验）、`if_iwxmld.h`（MLD 命令版本能力判断）、`if_iwxapi86.h`、`if_iwxreg.h`、`if_iwxvar.h`、`ItlIwx.hpp` |
| `itlwm/hal_iwm/` | AC 家族硬件抽象（coex/ctxt/fw/hw/io/led/mac80211/nvm/phy/power/px/rx/scan/tx/utils/rs） |
| `itlwm/hal_iwn/` | 老 N 家族硬件抽象 |
| `itl80211/` | 802.11 协议兼容层：`compat.cpp/h`、`ItlDma.cpp/hpp`（DMA 映射）、`linux/`、`openbsd/` 兼容头、`zutil.c/h` |
| `include/FwBinary.cpp` | 编译期嵌入的固件二进制数组（fwNumber = 53，c109 已嵌入）；`FwData.h` 为固件数据声明 |
| `include/HAL/` | HAL 服务/控制器/收发抽象头：`ItlHalService.cpp/hpp`、`ItlDriverController.hpp`、`ItlDriverInfo.hpp`、`ItlTx.hpp` |
| `include/Airport/`、`include/ClientKit/` | 复用的 macOS SPI 头目录 |
| `itlwm/firmware/` | 原始固件文件：26 个 `.ucode` + 7 个 `.pnvm`（随 `scripts/fw_gen.sh` / `tools/fwgen_embed.py` 汇入 FwBinary） |
| `scripts/` | `fw_gen.sh`（固件生成）、`load.sh` / `unload.sh`（加载卸载）、`prepare_tahoe_sdk.py`（SDK 准备）、`zlib_compress_fw.py`（固件压缩） |
| `tools/` | `fwgen_embed.py`（固件嵌入）、`scanbench`（扫描基准） |
| `itlwm.xcodeproj` | Xcode 工程；原生 target：`AirportItlwm`、`itlwm`、`fw` |
| `build_all272.sh` | 11 个 AirportItlwm 目标全量 Release 编译脚本 |
| `gen_goldengate.rb` | GoldenGate（macOS 27）目标 pbxproj 插入脚本 |
| `parse_fw.py` / `parse_diff.py` | 固件命令版本表离线解析 / 两份固件 diff 诊断脚本 |


---

## 三、驱动产物（11 个系统目标）

| 构建目标 | 对应 macOS | 主二进制大小（字节） | SHA256（主二进制） |
| --- | --- | --- | --- |
| AirportItlwm-High Sierra | 10.13 | 25618568 | `8a62ff26b1a3408b3dfe626ff58c65e2b376b0fc011582989e6e9e07a78707d7` |
| AirportItlwm-Mojave | 10.14 | 25618168 | `45554d2d90166a82887c749a27d367a18f0ea9f6e9c865246b097fed1c0a5c60` |
| AirportItlwm-Catalina | 10.15 | 25619312 | `ef15bb817ce4e6e13f913394f98a199cfa39345c19811df1b7bb51ff41c50dbc` |
| AirportItlwm-Big Sur | 11 | 25619456 | `3c3aebdfea70afc8fb3a64ecbd888a96b7f524eb2d4c1b5461829353355d4040` |
| AirportItlwm-Monterey | 12 | 25619544 | `5c82386b8d82d1590d61f9c39ce160e00a91509abfeed3782eb6cb6b065a46a3` |
| AirportItlwm-Ventura | 13 | 25615040 | `6b2a3bfb9a5e5cd134bdd9c389646d429e537855f6869eeaa46ba809a144c408` |
| AirportItlwm-Sonoma14.0 | 14.0 | 25657632 | `452a40aacaa1901369524264dce14b7bbbfe850fdeb2926f9cb7fba3405dd28c` |
| AirportItlwm-Sonoma14.4 | 14.4 | 25663552 | `79e0e134e243f038eb20c716149b97c6fb384c23763581ee6342087c11754710` |
| AirportItlwm-Sequoia | 15 | 25781688 | `297ef05124ebb0d45abb651ccb9035493cb82a442dc13330947527961ad1d863` |
| AirportItlwm-Tahoe | 26 | 25873392 | `358223d284e3ee90a9faf5625d1852b1a302bfec77125bd2bb09f8c9623a6691` |
| AirportItlwm-GoldenGate | 27 | 25873800 | `e7e6812d453377bc688f0e751e46d6bad748dd96d5fc53a3db191ecddad73a26` |


---

## 四、功能全量说明

### 4.1 工作模式与制式

- **站点（STA）模式**：作为无线客户端关联到 AP；不支持 AP 模式 / 热点 / IBSS 自建网络。
- **协议制式**：802.11a/b/g/n（HT）、ac（VHT）、ax（HE，Wi-Fi 6）、be（EHT，Wi-Fi 7）。
- **频段**：2.4GHz、5GHz、6GHz（6E / UHB）。
- **信道带宽**：20 / 40 / 80 / 160MHz；EHT 能力宣告中包含「6GHz 内 320MHz」能力位，320MHz 放行位图在固件命令中全开；实际 320MHz 是否可达受硬件、对端 AP 与地域规范限制。
- **MLO 多链路**：保留 MLO 策略位与 EMLSR（增强链路唤醒/休眠）进出状态机；当前以单链路 STA 为主，多链路聚合能力受框架与固件路径限制。

### 4.2 加密与认证

| 类型 | 支持情况 |
| --- | --- |
| 开放网络（Open） | ✓ |
| WEP | ✓（兼容遗留网络） |
| TKIP | ✓（兼容遗留网络） |
| CCMP（WPA2-PSK/个人） | ✓ |
| GCMP（11ax/be 加密） | ✓ |
| SAE（WPA3-个人） | ✓ |
| OWE（过渡增强开放） | ✓ |
| MFP / 802.11w（管理帧保护） | ✓ |
| 802.1X 企业认证 / EAPOL | 驱动透传 EAPOL 帧；实际认证协商由 airportd / WCL 完成 |


### 4.3 扫描与关联

- 主动 / 被动扫描，扫描结果进入扫描缓存（`Scan Cache Count`）。
- 6GHz 信道扫描门控：无 UHB/6GHz profile 的硬件默认不上 6GHz 扫描，避免空扫把链路踢掉。
- 扫描结果 SSID 空值、迟到 deauth/disassoc 提前终止 join 等历史问题已在本版修复。
- 自动加入已知网络；**无**主动 802.11k/v/r 邻居漫游，关联后的漫游由框架与固件策略决定。

### 4.4 速率控制与聚合

- TLC（速率控制）下发各带宽启用速率集；HE MCS-NSS 位图按收发流数配置。
- AMPDU 聚合（按硬件家族限制聚合帧位图上限）。
- EHT 启用速率集按固件 TLC 命令版本选择配置结构。
- 只读链路探针：在 ioreg 暴露 TX/RX NSS、信道带宽、MCS、速率档位，以及 AP 下发的 HE MCS-NSS 位图，用于诊断协商档位（不强制抬高流数/MCS）。

### 4.5 电源与总线

- 站点电源保存 / 唤醒流程（`pm.cpp`）。
- PCIe ASPM（L0s/L1）按当前不支持的策略关闭；LTR 延迟、XTAL 延迟等按家族配置。
- 待机 / 唤醒期间链路与 DMA 状态处理。
- 蓝牙共存（BT coex）：初始化 `bt_coex` 命令并上报 BTC 模式 / 2.4G、5G BTC profile 状态（探针只读；当前实测 BTC Profile 为 Disabled）。

### 4.6 AWDL / AirDrop

- AWDL 同步态（Master/Slave）、AWDL 调度周期；特性位含 Listener、Client、Promisc、P2P，由 plist 开关组合控制。

### 4.7 地域 / 法规域

- MCC（国家码）解析、LAR（地域感知监管）、LARI 配置、TAS（UHB 放行）。
- 国家码请求走 Intel OEM/MCC-API 源，回读 GET_CURRENT 校验是否被固件接受；被拒时回退 ME 源，不致命。
- 诊断探针记录 MCC 来源、请求码、是否接受、LARI 发送状态与所用命令长度。

### 4.8 固件管理与诊断

- 多候选固件数组：按家族依次尝试，ABI/命令版本不兼容则释放并回退到下一候选。
- PNVM（永久 NVM）按固件候选配对加载。
- 命令版本 ABI 校验：MAC / LINK / STA / SCAN 等命令版本与驱动支持表比对。
- 4096 字节诊断环形缓冲，单条日志超长截断钳制（本版已修复越界写风险）。
- 故障记录：初始化阶段标记、故障/恢复/链路测试计数，供 `wdutil info` 与 ioreg 探针读取。

---

## 五、启动参数（boot-args）

参数通过 NVRAM `boot-args` 传入，例如：

```
nvram boot-args="itlwm_cc=US itlwm_tas=1"
```

> 除特别说明外，下列参数在**不添加**时使用源码默认行为。当前日常使用**无需任何 Xiaofengitlwm  参数**（EHT 已默认开启）。

### 5.1 制式 / 带宽开关

| 参数 | 取值 | 默认 | 作用 |
| --- | --- | --- | --- |
| `itlwm_he=0` / `=1` | 0 关，1 开 | **开**（受 plist `Enable11ax` 约束） | 802.11ax（HE/Wi-Fi 6）开关；显式 `itlwm_he=0` 可覆盖 plist 配置关闭 HE |
| `-novht` | 开关（出现即生效） | 关 | 禁用 VHT（802.11ac），只保留 HT/HE 能力 |
| `-noht40` | 开关 | 关 | 禁用 HT 40MHz 带宽，强制 20MHz HT |

### 5.2 6GHz / UHB 扫描

| 参数 | 取值 | 默认 | 作用 |
| --- | --- | --- | --- |
| `-itlwm_6ghz` | 开关 / 数值 | 关 | 强制把 6GHz 信道纳入有效信道集合并参与扫描验证 |
| `-itlwm_6ghzsim` | 开关 | 关 | 测试用：在本机法规 profile 无 6GHz 信道的情况下，模拟走一遍 6GHz 扫描路径（不改变真实法规域） |
| `itlwm_uhb=<数值>` | 位图 / 字符串（十六进制或十进制） | `0x00080001` | 覆盖 LARI 命令中的 UHB 放行位图（`oem_uhb_allow_bitmap`） |

### 5.3 国家码 / 地域（MCC / LAR / LARI / TAS）

| 参数 | 取值 | 默认 | 作用 |
| --- | --- | --- | --- |
| `itlwm_cc=XX` | 两位国家码（如 `US`、`CN`） | 自动解析；BZ 族走默认 MCC | 强制指定国家码 / MCC；大小写自动归一为大写。请求经 OEM/MCC-API 源下发并回读校验 |
| `-itlwm_lar` / `itlwm_lar` | 开关 | 关 | 关闭默认的地域感知（LAR）覆盖，保留固件自然定位更新流程 |
| `-itlwm_lari` / `itlwm_lari` | 开关 | 默认跳过 LARI 发送 | 控制是否向固件发送 LARI（地域配置变更）命令；不发时固件保留自身平台默认 |
| `-itlwm_mccprobe` | 开关 | 关 | 诊断用：在所有已知 MCC 源（1/2/3/4/7/5）上依次探测同一国家码的接受情况，结果记入诊断探针 |
| `itlwm_tas=0/1` / `-itlwm_tas` | 0 关，1 开；或开关 | 关 | 发送 TAS 配置表（无阻断国家列表 + USA UHB allowed）；美/加 profile 仅在 UHB 放行时才带有效 6GHz 条目 |

### 5.4 固件 API 选择

| 参数 | 取值 | 默认 | 作用 |
| --- | --- | --- | --- |
| `itlwm_gl_api=86\|92\|107` | GL 族固件 API 上限 | 0（候选数组默认最高 109） | 限制 GL 族（BE200 等）使用的固件 API 上限；非法取值会报错并中止 attach |
| `itlwm_ty_api=68\|89` | Ty 族固件 API | 68 | Ty 族（AX210 等）选 68（默认固件）或 89（MLD 路径固件）；仅当当前固件为 ty-a0-gf-a0-68 时生效 |

### 5.5 认证标识

| 参数 | 取值 | 默认 | 作用 |
| --- | --- | --- | --- |
| `-saepwid=<id>` | 字符串（Password Identifier） | 无 | 为需要 Password Identifier 的 H2E / SAE 网络提供 SAE 密码标识；macOS 网络配置 UI 无此字段，故用启动参数覆盖 |

### 5.6 不再使用的参数

| 参数 | 状态 | 说明 |
| --- | --- | --- |
| `itlwm_eht=1` | **已移除** | EHT（802.11be / Wi-Fi 7）改为默认开启：满足 BZ/FM、MLD API、TLC 命令版本等条件即宣告 EHT 能力，不再依赖该参数；源码中已删除对应 `PE_parse_boot_argn` 判断 |

---

## 六、Info.plist 功能开关

`itlwm/Info.plist` 中的功能开关，读取时若键缺失默认视为**开启**。当前打包默认值均为 `<true/>`。

| plist 键 | 默认 | 控制内容 |
| --- | --- | --- |
| `EnableDriver` | 开 | 驱动总使能 |
| `EnableAX210` | 开 | AX210 家族使能 |
| `EnableBE200` | 开 | BE200 / BE 家族使能 |
| `EnableWiFi6Plus` | 开 | Wi-Fi 6 Plus（含部分 UHB 能力）使能 |
| `Enable11ax` | 开 | 802.11ax（HE）使能；可被 `itlwm_he=0` 覆盖 |
| `EnableMLO` | 开 | 多链路操作（MLO）策略使能 |
| `EnableEMLSR` | 开 | EMLSR 进出策略使能 |
| `EnableTTLM` | 开 | TTLM（终端到链路映射）策略使能 |
| `EnableAWDL` | 开 | AWDL（AirDrop 直连同步）总开关；关闭则下列 AWDL 子位均不生效 |
| `EnableAWDLListener` | 开 | AWDL Listener 特性位 |
| `EnableAWDLClient` | 开 | AWDL Client 特性位 |
| `EnableAWDLPromisc` | 开 | AWDL Promisc（混杂监听）特性位 |
| `EnableAWDLP2P` | 开 | AWDL P2P 特性位 |

---

## 七、无线网卡支持清单

PCI 厂商 ID 固定为 Intel `0x8086`；下表 `设备 ID` 为 PCI Device ID。子系统 ID（subdevice）用于区分公版 / Killer 贴牌 / 不同 SKU，同设备 ID 下多子系统条目已在源码 `iwl_dev_info_table` 中逐条列出。

### 7.1 Wi-Fi 7 —— GL / BZ 族（hal_iwx）

| 设备 ID | 族 | 型号（源码显示名） | 固件候选 |
| --- | --- | --- | --- |
| `0x272b` | GL | Intel(R) Wi-Fi 7 BE200 / BE202 / Killer GL（experimental） | `gl-c0-fm-c0`：c109 → c107 → 92 → 86；PNVM `gl-c0-fm-c0-92.pnvm` |
| `0xa840` | BZ | Intel(R) Wi-Fi 7 BE201 / Killer BZ（experimental） | `bz-b0-fm-c0`：c107 → 92；PNVM `bz-b0-fm-c0.pnvm` |
| `0x7740` | BZ | Intel(R) Wi-Fi 7 BE201 / Killer BZ | 同上 |
| `0x4d40` | BZ | Intel(R) Wi-Fi 7 BE201 / Killer BZ | `bz-b0-gf-a0-92.ucode` + `bz-b0-gf-a0.pnvm` |


### 7.2 Wi-Fi 6 —— AX 族（hal_iwx）

| 设备 ID | 族 / 配置 | 型号 |
| --- | --- | --- |
| `0x2723` | AX200（cc） | Intel Wi-Fi 6 AX200；Killer 1650w/1650x（子系统 0x1653/0x1654） |
| `0x2725` | So | AX210（ty/so-hr/gf）、AX211（so-gf）、AX411（so-gf4）；Killer 1675w/1675x（0x1673/0x1674） |
| `0x2726` | SnJ | AX211（snj-gf/hr）、AX411（sosnj-gf4）；AX201 Killer 1650s/1650i（0x1651/0x1652）、Killer 1690s/1690i（0x1691/0x1692）、Killer 1675s/1675i（0x1671/0x1672） |
| `0x2720` | QnJ | AX411 衍生（QnJ 平台） |
| `0x2729` | Ma | Ma 平台 AX211 衍生 |
| `0x7E40` | Ma | AX211 / Killer 1675s（0x1671）/ 1675i（0x1672） |
| `0x51F0` | So / SoSnJ | AX411；Killer 1690s（0x1691）/ 1690i（0x1692） |
| `0x51F1` | So | AX411；Killer 1690i（0x1692） |
| `0x54F0` | So / SoSnJ | AX411；Killer 1690s/1690i |
| `0x7A70` | So | AX411；Killer 1690s/1690i |
| `0x7AF0` | So | AX411；Killer 1690s/1690i |
| `0x7F70` | So | AX411；Killer 1690s/1690i、Killer 1675s/1675i |
| `0x02F0` | QuZ | AX201 / AX1650（QuZ-hr） |
| `0x06F0` | Qu | Qu 平台 |
| `0x34F0` | Qu（中延迟） | Qu 平台 |
| `0x3DF0` | Qu（中延迟） | Qu 平台 |
| `0x4DF0` | Qu（中延迟） | Qu 平台 |
| `0x43F0` | Qu（HR） | AX201；Killer 1650s/1650i（0x1651/0x1652） |
| `0xA0F0` | Qu（长延迟） | AX201；Killer 1650s/1650i |

### 7.3 AC 家族（hal_iwm）

| 设备 ID | 型号 |
| --- | --- |
| `0x08b1` / `0x08b2` | Dual Band Wireless-AC 7260 |
| `0x08b3` / `0x08b4` | Dual Band Wireless-AC 3160 |
| `0x095a` / `0x095b` | Dual Band Wireless-AC 7265 |
| `0x3165` / `0x3166` | Dual Band Wireless-AC 3165 |
| `0x24f3` / `0x24f4` | Dual Band Wireless-AC 8260 |
| `0x24f5` / `0x24f6` | Dual Band Wireless-AC 4165 |
| `0x24fb` | Dual Band Wireless-AC 3168 |
| `0x24fd` | Dual Band Wireless-AC 8265 |
| `0x2526` | Wireless-AC 9260 |
| `0x9df0` / `0xa370` / `0x31DC` / `0x30DC` / `0x271C` / `0x271B` | Wireless-AC 9560 |
| `0x42a4` / `0x00a0` / `0x00a4` / `0x02a0` / `0x40a4` | Wireless-AC 9462 |
| `0x0060` / `0x0064` / `0x0260` / `0x0264` | Wireless-AC 9461 |

### 7.4 老 N 家族（hal_iwn）

覆盖 Intel Centrino / WiFi Link 老一代 N 系列：

| 设备 ID | 型号 |
| --- | --- |
| `0x4229` / `0x4230` | Wireless WiFi Link 4965 |
| `0x4232` / `0x4237` | WiFi Link 5100 |
| `0x423c` / `0x423d` | WiFi Link 5150 |
| `0x4235` / `0x4236` | WiFi Link 5300 |
| `0x423a` / `0x423b` | WiFi Link 5350 |
| `0x0083` / `0x0084` | WiFi Link 1000 |
| `0x422b` / `0x4238` | Centrino Ultimate-N 6300 |
| `0x422c` / `0x4239` | Centrino Advanced-N 6200 |
| `0x0087` / `0x0089` | Centrino Advanced-N 6250 |
| `0x0082` / `0x0085` | Centrino Advanced-N 6205 |
| `0x0090` / `0x0091` | Centrino Advanced-N 6030 |
| `0x008a` / `0x008b` | WiFi Link 1030 |
| `0x08ae` / `0x08af` | Centrino Wireless-N 100 |
| `0x0896` / `0x0897` | Centrino Wireless-N 130 |
| `0x088e` / `0x088f` | Centrino Advanced-N 6235 |
| `0x0887` / `0x0888` | Centrino Wireless-N 2230 |
| `0x0890` / `0x0891` | Centrino Wireless-N 2200 |
| `0x0892` / `0x0893` | Centrino Wireless-N 135 |
| `0x0894` / `0x0895` | Centrino Wireless-N 105 |
| `0x0885` / `0x0886` | Centrino Wireless-N 6150 |

---

## 八、固件清单（现代家族）



### 8.1 BZ / So / SnJ / Ma / Qu / Ty 族

固件目录 `itlwm/firmware/` 内其余 `.ucode` / `.pnvm` 按家族配对：

- BZ：`bz-b0-fm-c0-92/c107.ucode`、`bz-b0-fm-c0.pnvm`、`bz-b0-gf-a0-92.ucode`、`bz-b0-gf-a0.pnvm`
- Ma：`ma-b0-gf-a0-89`、`ma-b0-gf4-a0-89`、`ma-b0-hr-b0-89.ucode`
- Qu：`Qu-b0/c0-hr/jf-b0-68.ucode`、`QuZ-a0-hr/jf-b0-68.ucode`
- So：`so-a0-gf-a0-68/89`、`so-a0-gf4-a0-68/89`、`so-a0-hr-b0-68/89`、`so-a0-jf-b0-68.ucode`，及对应 `.pnvm`
- Ty：`ty-a0-gf-a0-68/89.ucode`、`ty-a0-gf-a0.pnvm`
- CC：`cc-a0-68.ucode`

### 8.2 c109 命令版本（实测）

| 命令组 | 命令 | c109 版本 |
| --- | --- | --- |
| PHY（g1/c8） | PHY 配置 | 6 |
| LINK（g3/c9） | LINK_CONFIG | **9**（c107 为 8） |
| STA（g3/c10） | STA 配置 | 3 |
| MAC_CFG（g3/c8） | MAC 配置 | 4 |
| SCAN（g1/c13） | 扫描 | 18 |
| 数据路径 | TLC 管理配置 | 6 / 4 |

---

## 九、构建、装机与复核

### 9.1 编译环境

- 工具链：Xcode 26.6.0（`/Applications/Xcode-26.6.0.app/Contents/Developer`），x86_64 + arm64 fat clang。
- GoldenGate（macOS 27）复用 27 SDK 软链；deployment target 保持 10.15。
- 全量编译：`bash build_all272.sh`（11 个目标，Release 配置，逐个记录 `BUILD SUCCEEDED` / 错误首条）。

### 9.2 装机步骤（OC / EFI）

1. 备份 EFI 现网 kext 与 `config.plist`（本版备份目录：`装机备份-2026-12-06-2.7.2-c109修复前/`）。
2. 将对应系统目标的 `AirportItlwm.kext` 拷入 `EFI/OC/Kexts/`；FAT32 分区拷入时清除 `._*` 与 `.DS_Store` 元数据。
3. `config.plist` 的 `Kernel → Add` 中保持对应 kext 条目（本版未改动 config.plist）。
4. **手动重启**；重启回来后再做复核（驱动不主动重启 / 关机 / 睡眠）。


---

## 十、已知限制与边界

以下为受硬件、对端 AP 或 macOS 框架边界限制、驱动侧无法独立闭环的事项：

1. **链路单流 / 初始低 MCS（待排查）**：真机当前协商可能为 NSS 1、初始 MCS 0、较低 Tx 速率；可能与辅链天线接头、AP 下发 MCS-NSS 位图或速率爬升策略有关。**不应在驱动侧强行抬高流数或 MCS**，否则会与固件 / 对端能力冲突，导致重传或断连；需先核对天线与 AP 位图。
2. **6GHz 默认扫描**：6GHz 信道仅在支持列表内；默认扫描不上 6GHz AP，卡点在固件侧 6GHz 扫描 profile。可用 `-itlwm_6ghz` 强制纳入扫描验证。
3. **对端 AP 速率上限**：当前 AP 为 Wi-Fi 6 光猫（2x2/160/1024-QAM，5G 上限约 2402 Mbps）；Wi-Fi 7 的 2800 / 2882 / 5800 Mbps 档在该 AP 下物理不可达。
4. **框架边界**：无主动漫游（802.11k/v/r）；MLO 仅单链路 STA；不支持 AP 模式 / 热点 / IBSS；802.1X 企业认证由 airportd / WCL 协商，驱动只透传 EAPOL 帧。
5. **BZ 族固件**：BZ 设备最高仅 c107，未享 c109 / LINK v9；本机 BE200 走 GL 路径，不受影响。

---

