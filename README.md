# Anker BMS Protocol

**Device**: Anker Nano Power Bank, model A1116 (Zolo)  
**Transport**: USB CDC Serial, 115200bps / 8N1 / no flow control  
**Protocol**: Framed TLV with XOR checksum, command-response model  
**Source**: Reverse-engineered from JS web app + live serial scanning  

---

## Frame Format

```
Byte 0-1    Header      [0xFF, 0x09]
Byte 2-3    Length      Total frame length (LE, includes checksum)
Byte 4      Version     3
Byte 5      Slave ID    1
Byte 6      Func Type   15
Byte 7-8    Feature|Op  Feature(4 bits << 12) | Opcode(12 bits), big-endian
Byte 9..N-1 Payload     TLV-encoded data
Byte N      Checksum    XOR of bytes 0..N-1, masked to 0xFF
```

## Checksum

```
XOR all bytes except the last → & 0xFF
```

## TLV Encoding

| Type | Format | Example |
|------|--------|---------|
| U (raw) | `[Tag][Len][Value...]` | `A1 01 20` → tag=0xA1, len=1, value=0x20 |
| D (typed) | `[Tag][Len][Type][Value...]` | `A2 03 04 43 4E` → tag=0xA2, len=3, type=4, value="CN" |

## Opcode Map

### Commands (`0x200`–`0x3FF`)

| Opcode | ACK | Name | JS Known | Discovered | Data |
|--------|-----|------|----------|------------|------|
| `0x200` | `0xA00` | GET_ALL_INFO | Yes | — | Full device info + TLV |
| `0x2A1` | `0xAA1` | RTC_CALIBRATION | Yes | — | Write RTC time |
| `0x2A2` | `0xAA2` | GET_ANOMALY_RECORDS | Yes | — | Fault log pagination |
| `0x2B2` | `0xAB2` | PROTECTION_TOGGLE | No | **Scan** | ACK only (A0=01) |
| `0x2B3` | `0xAB3` | PROTECTION_TOGGLE | No | **Scan** | ACK only (A0=01) |
| `0x2B4` | `0xAB4` | PROTECTION_TOGGLE | No | **Scan** | ACK only (A0=01) |
| `0x2B5` | `0xAB5` | PROTECTION_TOGGLE | No | **Scan** | ACK only (A0=01) |
| `0x2B6` | `0xAB6` | PROTECTION_TOGGLE | No | **Scan** | ACK only (A0=01) |
| `0x2BB` | — | **RESET** | No | **Scan** | Disconnects device! |
| `0x2C4` | `0xAC4` | UNKNOWN | No | **Scan** | ACK only (A0=01) |
| `0x2C5` | `0xAC5` | UNKNOWN | No | **Scan** | ACK only (A0=01) |

### Device Reports (device-initiated)

| Opcode | Name | Interval |
|--------|------|----------|
| `0x310` | DEVICE_STATUS_REPORT | ~1 second (active) |

### ACK Pattern

`ACK = Command + 0x800` (e.g., `0x200 → 0xA00`, `0x2B6 → 0xAB6`)

---

## TLV Tag Reference

### Device Info (0xA00 / GET_ALL_INFO_ACK response)

| Tag | Name | Type | Description |
|-----|------|------|-------------|
| `0xA1` | DIRECTION | u8 | 0x20=space (query mode), 0x30='0' (config mode) |
| `0xBF` | SERIES_COUNT | u8 | Number of cells in series |
| `0xC1` | PARALLEL_COUNT | u8 | Number of parallel paths |
| `0xC2` | TOTAL_VOLTAGE | u16 LE | Total pack voltage (mV) |
| `0xC3` | CELL_VOLTAGES | array u16 LE | Per-cell voltages (mV) |
| `0xC4` | CURRENT | u8 dir + u16 LE | Current direction (0=idle,1=charging,2=discharging) + mA |
| `0xC5` | TEMPERATURE | array i16 LE | NTC temperatures (signed 0.1°C) |
| `0xC6` | FCC | u32 LE | Full Charge Capacity (mAh) |
| `0xC7` | RM | u32 LE | Remaining capacity (mAh) |
| `0xC8` | SOC | u8 + u8/100 | State of Charge (%) |
| `0xC9` | SOH | u8 | State of Health (%) |
| `0xCA` | CYCLE_COUNT | u16 LE | Charge/discharge cycles |
| `0xC9` | SN | ASCII string | Serial Number |
| `0xCA` | PN | ASCII string | Product Model code |
| `0xCB` | BATTERY_MODEL | ASCII string | Battery cell model |
| `0xCC-0xD5` | BATTERY_CODE_N | ASCII (type=4) | Battery pack codes 1-10 |

### Status Report (0x310 / DEVICE_STATUS_REPORT)

| Tag | Name | Description |
|-----|------|-------------|
| `0xA1` | MODE | 0x30 = report mode |
| `0xA2` | SOC | Battery percentage |
| `0xB1` | CURRENT | Current + direction |
| `0xC1-C4` | VOLTAGE/CELLS | Voltage data |
| `0xC5` | TEMPERATURE | NTC temperatures |
| `0xC6-C7` | FCC/RM | Capacity statistics |
| `0xC9` | SOH | Health percentage |
| `0xCA` | CYCLE_COUNT | Cycle count |
| `0xCB` | FAULT_STATUS? | Fault flags |

### Anomaly Records (0xAA2 / GET_ANOMALY_RECORDS_ACK)

| Tag | Name | Description |
|-----|------|-------------|
| `0xB0` | TOTAL_COUNT | Total anomaly records |
| `0xB1-B9` | RECORD_0-8 | Anomaly records (max 10, 9th=0xC0) |
| `0xC0` | RECORD_9 | 9th anomaly record (special tag) |
| `0xC1` | HAS_MORE | More pages available flag |
| `0xC2` | LAST_INDEX | Index of last record |

Anomaly record format:
```
[Type u8] [Timestamp u32 LE] [FaultCode u16 LE] [Optional: temperature/voltage data]
```

---

## Fault/Protection Types (from JS source)

| Index | Name | Description |
|-------|------|-------------|
| 0 | CHARGE_OVER_CURRENT | Charging current exceeded limit |
| 1 | DISCHARGE_OVER_CURRENT | Discharging current exceeded limit |
| 2 | CELL_OVER_VOLTAGE | Single cell voltage too high |
| 3 | CELL_UNDER_VOLTAGE | Single cell voltage too low |
| 4 | TOTAL_OVER_VOLTAGE | Pack voltage too high |
| 5 | TOTAL_UNDER_VOLTAGE | Pack voltage too low |
| 6 | CHARGE_SHORT_CIRCUIT | Short on charge port |
| 7 | DISCHARGE_SHORT_CIRCUIT | Short on discharge port |
| 8 | CHARGE_OTP | Over-temperature during charge |
| 9 | CHARGE_UTP | Under-temperature during charge |
| 10 | DISCHARGE_OTP | Over-temperature during discharge |
| 11 | DISCHARGE_UTP | Under-temperature during discharge |
| 12 | MOS_OVER_TEMP | MOSFET over-temperature |
| 13 | ENV_OVER_TEMP | Environment over-temperature |
| 14 | SOC_LOW | State of charge too low |
| 15 | OTHER | Other fault |

> **Note**: 5 protection toggle commands (`0x2B2`–`0x2B6`) were discovered. Their exact mapping to these 16 fault types is unconfirmed but they likely correspond to the first 5 types (indices 0–4), or are broader group toggles. Only 5 were found — less than the full 16 — suggesting they may be product-line-specific.

---

## Scan Results Summary

Full opcode space `0x000-0x3FF` scanned, confirmed hits only in two clusters:

```
0x200                          ← GET_ALL_INFO
...gap...
0x2A1  0x2A2                   ← RTC + ANOMALY
...gap...
0x2B2  0x2B3  0x2B4  0x2B5  0x2B6  ← Protection toggles (5)
...gap (0x2BB = RESET ⚠)...
0x2C4  0x2C5                   ← Unknown (2)
...gap to 0x3FF (no hits)...
```

**Total discovered**: 12 valid commands (3 JS-known + 7 new + 1 confirmed reset + 1 status report)

---

## Usage (Python CLI)

```bash
cd temp1
uv run bms-cli --help

# Get device info (default command)
uv run bms-cli COM3

# Explicit commands
uv run bms-cli COM3 --get-info
uv run bms-cli COM3 --rtc              # sync clock
uv run bms-cli COM3 --anomaly          # read fault records
uv run bms-cli COM3 --anomaly-all      # read all fault records
uv run bms-cli COM3 --monitor 30       # real-time monitoring

# Discovery
uv run bms-cli COM3 --probe 0x2B2      # test single opcode
uv run bms-cli COM3 --scan 0x200-0x210 # scan opcode range

# Low-level (Python API)
uv run python -c "
from bms_client import *
c = BMSClient('COM3')
c.connect()
info = c.get_all_info()
print(f'SN={info.serial_number} SOC={info.soc}%')
c.disconnect()
"
```
