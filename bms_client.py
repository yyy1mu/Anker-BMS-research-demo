"""
BMS Protocol Client - Python implementation
Communicates with Anker smart power bank via Web Serial API (USB CDC)
Protocol: TLV over framed serial, 115200/8N1, XOR checksum
"""

import struct
import time
import logging
from dataclasses import dataclass, field
from typing import Optional

logging.basicConfig(level=logging.INFO, format="[BMS] %(message)s")
log = logging.getLogger("bms")

# ─── Protocol Constants ───────────────────────────────────────────

HEADER = b"\xff\x09"
VERSION = 3
SLAVE_ID = 1
FUNCTION_TYPE = 15
FEATURE = 0
SERIAL_BAUD = 115200
MAX_RETRY = 3
TIMEOUT = 1.5


# ─── Opcodes ──────────────────────────────────────────────────────

class Opcode:
    GET_ALL_INFO = 0x200
    GET_ALL_INFO_ACK = 0xA00
    RTC_CALIBRATION = 0x2A1
    RTC_CALIBRATION_ACK = 0xAA1
    GET_ANOMALY_RECORDS = 0x2A2
    GET_ANOMALY_RECORDS_ACK = 0xAA2
    DEVICE_STATUS_REPORT = 0x310
    DEVICE_STATUS_REPORT_ACK = 0xB10


def ack_opcode(cmd: int) -> int:
    """ACK opcode = command opcode + 0x800"""
    return cmd + 0x800


# ─── TLV Tags (device info response) ──────────────────────────────

class Tag:
    DIRECTION = 161
    SOC = 166
    SOH = 169
    CYCLE_COUNT = 190
    SERIES_COUNT = 191
    PARALLEL_COUNT = 193
    TOTAL_VOLTAGE = 194
    CELL_VOLTAGES = 195
    CURRENT = 196
    TEMPERATURE = 197
    FCC = 198
    RM = 199
    RTC_TIME = 200
    SN = 201
    PN = 202
    BATTERY_MODEL = 203
    # Battery code tags: 204~213


# ─── Data Classes ─────────────────────────────────────────────────

@dataclass
class Cell:
    index: int
    voltage: int  # mV


@dataclass
class DeviceInfo:
    device_id: str = ""
    serial_number: str = ""
    product_model: str = ""
    product_name: str = ""
    manufacturer: str = ""
    battery_model: str = ""
    battery_codes: list = field(default_factory=list)
    brand: str = "Anker"
    series_count: int = 0
    parallel_count: int = 0
    total_voltage: int = 0  # mV
    cells: list = field(default_factory=list)  # list of Cell
    current_direction: int = 0  # 0=idle, 1=charging, 2=discharging
    is_charging: bool = False
    current: int = 0  # mA
    temperatures: list = field(default_factory=list)  # 0.1°C
    temperature: float = 0.0  # °C
    temperature_max: float = 0.0
    temperature_min: float = 0.0
    soc: float = 0.0  # %
    soh: int = 0  # %
    capacity: int = 0  # mAh (FCC)
    remaining_capacity: int = 0  # mAh (RM)
    cycle_count: int = 0
    timestamp: str = ""


@dataclass
class AnomalyRecord:
    id: str = ""
    timestamp: str = ""
    fault_time: int = 0
    fault_code: int = 0
    anomaly_type: int = 0
    level: str = "WARNING"
    temperature: float = 0.0
    total_voltage: int = 0
    voltage: int = 0
    current: int = 0
    cell_voltages: list = field(default_factory=list)
    description: str = ""


@dataclass
class ParsedPacket:
    header: bytes = b""
    length: int = 0
    version: int = 0
    slave_id: int = 0
    function_type: int = 0
    feature: int = 0
    opcode: int = 0
    data: bytes = b""
    checksum: int = 0
    raw: bytes = b""


# ─── Low-level helpers ────────────────────────────────────────────

def checksum(data: bytes) -> int:
    """XOR checksum of all bytes, masked to 8 bits."""
    c = 0
    for b in data:
        c ^= b
    return c & 0xFF


def hexstr(data: bytes) -> str:
    return " ".join(f"{b:02X}" for b in data)


# ─── Integer codecs ───────────────────────────────────────────────

def read_le16(data: bytes, offset: int = 0) -> int:
    return data[offset] | (data[offset + 1] << 8)


def read_be16(data: bytes, offset: int = 0) -> int:
    return (data[offset] << 8) | data[offset + 1]


def read_le32(data: bytes, offset: int = 0) -> int:
    return (
        data[offset]
        | (data[offset + 1] << 8)
        | (data[offset + 2] << 16)
        | (data[offset + 3] << 24)
    )


def to_le16(v: int) -> bytes:
    return bytes([v & 0xFF, (v >> 8) & 0xFF])


def to_le32(v: int) -> bytes:
    return bytes([v & 0xFF, (v >> 8) & 0xFF, (v >> 16) & 0xFF, (v >> 24) & 0xFF])


def decode_temp(low: int, high: int) -> float:
    """Decode two-byte temperature value (signed, 0.1°C units)."""
    val = (high << 8) | low
    if val & 0x8000:
        val -= 65536
    return val / 10.0


def decode_ascii(data: bytes) -> str:
    """Filter printable ASCII and decode."""
    filtered = bytes(b for b in data if 32 <= b <= 126)
    return filtered.decode("ascii", errors="ignore").strip()


# ─── TLV Encoding ─────────────────────────────────────────────────

def tlv_u(tag: int, value: bytes) -> bytes:
    """TLV type U: tag | length | raw value."""
    return bytes([tag, len(value)]) + value


def tlv_d(tag: int, dtype: int, value: bytes) -> bytes:
    """TLV type D: tag | 1+len(value) | type | value."""
    return bytes([tag, 1 + len(value), dtype]) + value


def tlv_decode(data: bytes) -> dict:
    """Decode TLV payload into {tag: value_bytes} dict."""
    result = {}
    offset = 0
    while offset < len(data):
        # Skip padding bytes (0x00 / 0xFF)
        while offset < len(data) and data[offset] in (0x00, 0xFF):
            offset += 1
        if offset + 1 >= len(data):
            break
        tag = data[offset]
        offset += 1
        length = data[offset]
        offset += 1
        if offset + length > len(data):
            log.warning(f"TLV overflow: tag=0x{tag:02X}, len={length}")
            break
        value = data[offset : offset + length]
        result[tag] = value
        offset += length
    return result


# ─── Packet Build & Parse ─────────────────────────────────────────

def build_packet(opcode: int, payload: bytes = b"") -> bytes:
    """
    Build a complete BMS protocol frame.

    Frame layout:
      0-1:  Header [0xFF, 0x09]
      2-3:  Total length (LE, including checksum)
      4:    Version (3)
      5:    Slave ID (1)
      6:    Function Type (15)
      7-8:  Feature(hi 4 bits) | Opcode(lo 12 bits), big-endian
      9..N: Payload (TLV)
      last: Checksum (XOR of all preceding bytes)
    """
    payload_len = len(payload)
    total_len = 9 + payload_len + 1  # header(2)+len(2)+ver(1)+sid(1)+func(1)+op(2)+payload+checksum(1)

    buf = bytearray(total_len)
    offset = 0

    # Header
    buf[offset : offset + 2] = HEADER
    offset += 2

    # Total length (LE)
    buf[offset : offset + 2] = to_le16(total_len)
    offset += 2

    # Version, Slave ID, Function Type
    buf[offset] = VERSION
    offset += 1
    buf[offset] = SLAVE_ID
    offset += 1
    buf[offset] = FUNCTION_TYPE
    offset += 1

    # Feature(4 bits) | Opcode(12 bits), stored big-endian
    feature_opcode = (FEATURE << 12) | (opcode & 0xFFF)
    buf[offset : offset + 2] = bytes([(feature_opcode >> 8) & 0xFF, feature_opcode & 0xFF])
    offset += 2

    # Payload
    if payload:
        buf[offset : offset + payload_len] = payload
        offset += payload_len

    # Checksum
    buf[offset] = checksum(buf[:offset])

    return bytes(buf)


def parse_packet(data: bytes) -> Optional[ParsedPacket]:
    """Parse a raw BMS protocol frame."""
    if len(data) < 10:
        return None
    if data[0:2] != HEADER:
        log.error(f"Bad header: {hexstr(data[0:2])}")
        return None

    # Verify checksum
    calc_cs = checksum(data[:-1])
    recv_cs = data[-1]
    if calc_cs != recv_cs:
        log.error(f"Checksum mismatch: calc=0x{calc_cs:02X}, recv=0x{recv_cs:02X}")
        return None

    offset = 2
    length = read_le16(data, offset)
    offset += 2
    version = data[offset]
    offset += 1
    slave_id = data[offset]
    offset += 1
    function_type = data[offset]
    offset += 1

    feature_opcode = read_be16(data, offset)
    feature = (feature_opcode >> 12) & 0xF
    opcode = feature_opcode & 0xFFF
    offset += 2

    payload = data[offset:-1]
    cs = data[-1]

    return ParsedPacket(
        header=data[0:2],
        length=length,
        version=version,
        slave_id=slave_id,
        function_type=function_type,
        feature=feature,
        opcode=opcode,
        data=payload,
        checksum=cs,
        raw=data,
    )


# ─── Response Decoders ────────────────────────────────────────────

def decode_device_info(payload: bytes, device_id: str = "", raw: bytes = b"") -> DeviceInfo:
    """Decode GET_ALL_INFO_ACK (0xA00) response payload."""
    info = DeviceInfo(device_id=device_id, timestamp=time.strftime("%Y-%m-%dT%H:%M:%S"))
    tlv = tlv_decode(payload)
    log_parts = []

    for tag, val in tlv.items():
        if tag == Tag.SERIES_COUNT:
            info.series_count = val[1] if len(val) > 1 else val[0]
            log_parts.append(f"series={info.series_count}")
        elif tag == Tag.PARALLEL_COUNT:
            info.parallel_count = val[1] if len(val) > 1 else val[0]
            log_parts.append(f"parallel={info.parallel_count}")
        elif tag == Tag.TOTAL_VOLTAGE:
            info.total_voltage = read_le16(val, 1)
            log_parts.append(f"total_v={info.total_voltage}mV")
        elif tag == Tag.CELL_VOLTAGES:
            cells = []
            has_type = (len(val) - 1) % 2 != 0
            start = 2 if has_type else 1
            count = val[1] if has_type else (len(val) - 1) // 2
            for i in range(count):
                off = start + 2 * i
                if off + 2 <= len(val):
                    v = read_le16(val, off)
                    cells.append(Cell(index=i + 1, voltage=v))
            info.cells = cells
            cell_str = ",".join(f"{c.voltage}mV" for c in cells)
            log_parts.append(f"cells=[{cell_str}]")
        elif tag == Tag.CURRENT:
            direction = val[1] if len(val) > 1 else 0
            current = read_le16(val, 2) if len(val) >= 4 else 0
            info.current_direction = direction
            info.is_charging = direction == 1
            info.current = current
            dir_str = {0: "idle", 1: "charging", 2: "discharging"}.get(direction, f"unknown({direction})")
            log_parts.append(f"current={info.current}mA({dir_str})")
        elif tag == Tag.TEMPERATURE:
            temps = []
            count = val[1] if len(val) > 1 else 1
            for i in range(count):
                off = 2 + 2 * i
                if off + 2 <= len(val):
                    t = decode_temp(val[off], val[off + 1])
                    temps.append(t)
            info.temperatures = temps
            if len(temps) >= 2:
                info.temperature = temps[1]
            elif temps:
                info.temperature = temps[0]
            info.temperature_max = max(temps) if temps else 0.0
            info.temperature_min = min(temps) if temps else 0.0
            temp_str = ",".join(f"{t:.1f}°C" for t in temps)
            log_parts.append(f"temp=[{temp_str}]")
        elif tag == Tag.FCC:
            info.capacity = read_le32(val, 1) if len(val) >= 5 else 0
            log_parts.append(f"FCC={info.capacity}mAh")
        elif tag == Tag.RM:
            info.remaining_capacity = read_le32(val, 1) if len(val) >= 5 else 0
            log_parts.append(f"RM={info.remaining_capacity}mAh")
        elif tag == Tag.SOC:
            if len(val) >= 3:
                info.soc = val[1] + val[2] / 100.0
            elif len(val) >= 2:
                info.soc = val[1]
            log_parts.append(f"SOC={info.soc}%")
        elif tag == Tag.SOH:
            info.soh = val[1] if len(val) > 1 else val[0]
            log_parts.append(f"SOH={info.soh}%")
        elif tag == Tag.CYCLE_COUNT:
            info.cycle_count = read_le16(val, 1)
            log_parts.append(f"cycles={info.cycle_count}")
        elif tag == Tag.SN:
            info.serial_number = decode_ascii(val[1:]) if len(val) > 1 else decode_ascii(val)
            log_parts.append(f"SN={info.serial_number}")
        elif tag == Tag.PN:
            model = decode_ascii(val[1:]) if len(val) > 1 else decode_ascii(val)
            info.product_model = model
            info.product_name = f"data.productModel.{model}"
            log_parts.append(f"model={info.product_model}")
        elif tag == Tag.BATTERY_MODEL:
            info.battery_model = decode_ascii(val[1:]) if len(val) > 1 else decode_ascii(val)
            log_parts.append(f"battery_model={info.battery_model}")
        elif 204 <= tag <= 213:
            # Battery code tags
            if len(val) > 1 and val[0] == 4:
                code = decode_ascii(val[1:])
                if code:
                    info.battery_codes.append(code)
                    log_parts.append(f"battery{tag-203}_code={code}")

    log.info(f"0xA00 Device Info: {' | '.join(log_parts)}")

    return info


def decode_status_report(payload: bytes, device_id: str = "", raw: bytes = b"") -> dict:
    """
    Decode DEVICE_STATUS_REPORT (0x310) response payload.
    Returns a dict compatible with DeviceInfo structure for UI updates.
    """
    tlv = tlv_decode(payload)
    result = {"device_id": device_id, "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S")}
    log_parts = []

    for tag, val in tlv.items():
        if tag == 193:  # SERIES_COUNT
            result["series_count"] = val[1] if len(val) > 1 else val[0]
            log_parts.append(f"series={result['series_count']}")
        elif tag == 194:  # PARALLEL_COUNT
            result["parallel_count"] = val[1] if len(val) > 1 else val[0]
            log_parts.append(f"parallel={result['parallel_count']}")
        elif tag == 195:  # TOTAL_VOLTAGE
            result["total_voltage"] = read_le16(val, 1)
            log_parts.append(f"total_v={result['total_voltage']}mV")
        elif tag == 196:  # CELL_VOLTAGES
            cells = []
            has_type = (len(val) - 1) % 2 != 0
            start = 2 if has_type else 1
            count = val[1] if has_type else (len(val) - 1) // 2
            for i in range(count):
                off = start + 2 * i
                if off + 2 <= len(val):
                    cells.append({"index": i + 1, "voltage": read_le16(val, off)})
            result["cells"] = cells
            cell_str = ",".join(f"{c['voltage']}mV" for c in cells)
            log_parts.append(f"cells=[{cell_str}]")
        elif tag == 197:  # CURRENT
            direction = val[1] if len(val) > 1 else 0
            current = read_le16(val, 2) if len(val) >= 4 else 0
            result["current_direction"] = direction
            result["is_charging"] = direction == 1
            result["current"] = current
            dir_str = {0: "idle", 1: "charging", 2: "discharging"}.get(direction, f"?")
            log_parts.append(f"current={current}mA({dir_str})")
        elif tag == 198:  # TEMPERATURES
            temps = []
            count = val[1] if len(val) > 1 else 1
            for i in range(count):
                off = 2 + 2 * i
                if off + 2 <= len(val):
                    temps.append(decode_temp(val[off], val[off + 1]))
            result["temperatures"] = temps
            if len(temps) >= 2:
                result["temperature"] = temps[1]
            elif temps:
                result["temperature"] = temps[0]
            result["temperature_max"] = max(temps) if temps else 0.0
            result["temperature_min"] = min(temps) if temps else 0.0
            temp_str = ",".join(f"{t:.1f}°C" for t in temps)
            log_parts.append(f"temp=[{temp_str}]")
        elif tag == 199:  # FCC
            result["capacity"] = read_le32(val, 1) if len(val) >= 5 else 0
            log_parts.append(f"FCC={result['capacity']}mAh")
        elif tag == 200:  # RM
            result["remaining_capacity"] = read_le32(val, 1) if len(val) >= 5 else 0
            log_parts.append(f"RM={result['remaining_capacity']}mAh")
        elif tag == 162:  # SOC (in status report tags)
            if len(val) >= 3:
                result["soc"] = val[1] + val[2] / 100.0
            elif len(val) >= 2:
                result["soc"] = val[1]
            log_parts.append(f"SOC={result['soc']}%")
        elif tag == 201:  # SOH (in status report tags)
            result["soh"] = val[1] if len(val) > 1 else val[0]
            log_parts.append(f"SOH={result['soh']}%")
        elif tag == 177:  # CYCLE_COUNT (in status report tags)
            result["cycle_count"] = read_le16(val, 1)
            log_parts.append(f"cycles={result['cycle_count']}")
        elif tag == 202:  # FAULT_STATUS
            fault_status = read_le16(val, 1) if len(val) >= 3 else 0
            result["fault_status"] = fault_status
            faults = [i for i in range(16) if fault_status & (1 << i)]
            result["faults"] = faults
            log_parts.append(f"faults=0x{fault_status:04X}")
        elif tag == 203:  # ANOMALY_UPDATE
            result["has_anomaly_update"] = val[1] == 1 if len(val) > 1 else False
            log_parts.append(f"anomaly_update={result['has_anomaly_update']}")

    log.info(f"0x310 Status Report: {' | '.join(log_parts)}")
    return result


def decode_anomaly_record(data: bytes) -> Optional[AnomalyRecord]:
    """Decode a single anomaly record from TLV data."""
    log_parts = []
    try:
        offset = 0
        if offset + 1 > len(data):
            return None

        anomaly_type = data[offset]  # type byte
        offset += 1

        if offset + 4 > len(data):
            return None
        fault_time = read_le32(data, offset)
        offset += 4

        if offset + 2 > len(data):
            return None
        fault_code = read_le16(data, offset)
        offset += 2

        record = AnomalyRecord(
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(fault_time)),
            fault_time=fault_time,
            fault_code=fault_code,
            anomaly_type=anomaly_type,
            description=f"data.faultType.0x{fault_code:04X}",
        )

        # End of data (skip trailing 0xFF padding)
        end = len(data)
        if data[-1] == 0xFF:
            end -= 1

        if fault_code in (3, 7, 8, 9, 16, 17):  # Temperature faults
            if end >= offset + 2:
                record.temperature = decode_temp(data[offset], data[offset + 1])
                offset += 2
                log_parts.append(f"temp={record.temperature}°C")
        elif fault_code in (4, 5, 18, 19):  # Voltage faults
            if end >= offset + 2:
                record.total_voltage = read_le16(data, offset)
                record.voltage = record.total_voltage
                offset += 2
                log_parts.append(f"total_v={record.total_voltage}mV")
            cells = []
            while offset + 2 <= end:
                cells.append(read_le16(data, offset))
                offset += 2
            if cells:
                record.cell_voltages = cells
                cell_str = ",".join(f"{(v / 1000):.3f}V" for v in cells)
                log_parts.append(f"cells=[{cell_str}]")
        else:
            if offset < end:
                raw_rest = data[offset:end]
                log_parts.append(f"raw={hexstr(raw_rest)}")

        # Build unique ID
        suffix = ""
        if record.temperature:
            suffix = f"-temp{record.temperature}"
        elif record.total_voltage:
            suffix = f"-volt{record.total_voltage}"
        elif record.voltage:
            suffix = f"-v{record.voltage}"
        record.id = f"anomaly-{fault_time}-{fault_code}{suffix}"

        return record
    except Exception as e:
        log.error(f"Decode anomaly record failed: {e}")
        return None


def decode_anomaly_response(payload: bytes, raw: bytes = b"") -> dict:
    """Decode GET_ANOMALY_RECORDS_ACK (0xAA2) response."""
    tlv = tlv_decode(payload)
    records = []

    # Tag 176 (0xB0): total record count
    total_tag = tlv.get(176)
    total_count = 0
    if total_tag and len(total_tag) > 1:
        total_count = total_tag[-1] if len(total_tag) > 1 else total_tag[0]

    for i in range(min(total_count, 10)):
        tag = 192 if i == 9 else 177 + i
        rec_data = tlv.get(tag)
        if not rec_data:
            log.warning(f"Missing anomaly data tag 0x{tag:02X}")
            continue
        record = decode_anomaly_record(rec_data)
        if record:
            records.append(record)
        else:
            log.error(f"Failed to decode anomaly record #{i + 1}")

    # Tag 193 (0xC1): hasMore flag
    has_more_tag = tlv.get(193)
    has_more = bool(has_more_tag) and len(has_more_tag) >= 2 and has_more_tag[1] == 1

    # Tag 194 (0xC2): lastIndex
    last_index_tag = tlv.get(194)
    last_index = -1
    if last_index_tag and len(last_index_tag) > 0:
        idx_data = last_index_tag
        if idx_data[0] == 1 and len(idx_data) > 1:
            idx_data = idx_data[1:]
        if len(idx_data) == 1:
            last_index = idx_data[0]
        elif len(idx_data) >= 2:
            last_index = read_le16(idx_data, 0)

    if records:
        rec_str = " | ".join(
            f"{time.strftime('%H:%M:%S', time.gmtime(r.fault_time))}(0x{r.fault_code:X})"
            for r in records
        )
        log.info(f"Anomaly response: {len(records)} records | hasMore={has_more} | lastIdx={last_index} | {rec_str}")

    return {
        "records": records,
        "has_more": has_more,
        "last_index": last_index,
        "total_count": total_count,
    }


# ─── Command Builders ─────────────────────────────────────────────

def build_get_all_info(locale: str = "CN", app_user_id: str = "WEB_USER_001") -> bytes:
    """Build GET_ALL_INFO (0x200) command packet."""
    tlvs = []

    # Tag 161 (0xA1): direction/control byte
    tlvs.append(tlv_u(161, bytes([32])))

    # Tag 162 (0xA2): locale code (2 bytes ASCII)
    locale_bytes = locale.upper()[:2].encode("ascii")
    lang_pad = locale_bytes.ljust(2, b"\x00")
    tlvs.append(tlv_d(162, 4, lang_pad))

    # Tag 163 (0xA3): AppUserID
    if app_user_id:
        user_bytes = app_user_id.encode("ascii")
        tlvs.append(tlv_d(163, 4, user_bytes))

    # Tag 254 (0xFE): timestamp (4 bytes LE Unix)
    ts = int(time.time())
    tlvs.append(tlv_d(254, 3, to_le32(ts)))

    # Concatenate TLVs
    total = sum(len(t) for t in tlvs)
    payload = bytearray(total)
    off = 0
    for t in tlvs:
        payload[off : off + len(t)] = t
        off += len(t)

    log.info(f"Build GET_ALL_INFO: locale={locale}, user={app_user_id}, ts={ts}")
    log.info(f"  TLV payload: {hexstr(bytes(payload))}")

    return build_packet(Opcode.GET_ALL_INFO, bytes(payload))


def build_rtc_calibration() -> bytes:
    """Build RTC_CALIBRATION (0x2A1) command packet."""
    tlvs = []

    # Tag 161: control
    tlvs.append(tlv_u(161, bytes([32])))

    # Tag 162: timestamp (3 bytes LE, seconds)
    ts = int(time.time())
    ts_bytes = to_le32(ts)[:3]  # Only 3 bytes
    tlvs.append(tlv_d(162, 3, ts_bytes))

    total = sum(len(t) for t in tlvs)
    payload = bytearray(total)
    off = 0
    for t in tlvs:
        payload[off : off + len(t)] = t
        off += len(t)

    log.info(f"Build RTC_CALIBRATION: ts={ts} ({time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ts))})")
    log.info(f"  TLV payload: {hexstr(bytes(payload))}")

    return build_packet(Opcode.RTC_CALIBRATION, bytes(payload))


def build_get_anomaly_records(
    count: int = 1,
    pagesize: int = 10,
    fetch_all: bool = False,
    start_index: int = 0,
) -> bytes:
    """Build GET_ANOMALY_RECORDS (0x2A2) command packet."""
    tlvs = []

    # Tag 161: query count
    tlvs.append(tlv_u(161, bytes([33])))

    # Tag 162: fetch_all flag
    tlvs.append(tlv_u(162, bytes([1 if fetch_all else 0])))

    # Tag 163: start_index (2 bytes LE)
    tlvs.append(tlv_u(163, to_le16(start_index)))

    total = sum(len(t) for t in tlvs)
    payload = bytearray(total)
    off = 0
    for t in tlvs:
        payload[off : off + len(t)] = t
        off += len(t)

    log.info(f"Build GET_ANOMALY_RECORDS: count={count}, page={pagesize}, all={fetch_all}, start={start_index}")
    log.info(f"  TLV payload: {hexstr(bytes(payload))}")

    return build_packet(Opcode.GET_ANOMALY_RECORDS, bytes(payload))


def build_status_ack(send_ack: bool = True) -> bytes:
    """Build DEVICE_STATUS_REPORT_ACK (0xB10) response packet."""
    tlvs = []

    # Tag 161: control
    tlvs.append(tlv_u(161, bytes([32])))

    # Tag 160: ack flag
    tlvs.append(tlv_d(160, 1, bytes([0 if send_ack else 1])))

    total = sum(len(t) for t in tlvs)
    payload = bytearray(total)
    off = 0
    for t in tlvs:
        payload[off : off + len(t)] = t
        off += len(t)

    return build_packet(Opcode.DEVICE_STATUS_REPORT_ACK, bytes(payload))


# ─── Frame Parser (ring buffer style) ─────────────────────────────

class FrameParser:
    """
    Stateful frame parser that accumulates bytes from serial stream
    and extracts complete BMS protocol frames.
    """

    def __init__(self):
        self.buffer = bytearray()

    def feed(self, data: bytes) -> list:
        """
        Feed raw bytes into parser. Returns list of complete ParsedPacket objects.
        """
        self.buffer.extend(data)
        packets = []

        # Limit processing loops to prevent infinite spins on corrupt data
        max_loops = 50
        loop_count = 0

        while len(self.buffer) >= 10 and loop_count < max_loops:
            loop_count += 1

            # Find header [0xFF, 0x09]
            header_idx = -1
            for i in range(len(self.buffer) - 1):
                if self.buffer[i] == 0xFF and self.buffer[i + 1] == 0x09:
                    header_idx = i
                    break

            if header_idx == -1:
                if len(self.buffer) > 512:
                    # Discard noise
                    discarded = bytes(self.buffer[:512])
                    del self.buffer[:512]
                    log.warning(f"No header found, discarded 512 bytes: {hexstr(discarded)}")
                    continue
                else:
                    break  # Wait for more data

            if header_idx > 0:
                # Discard bytes before header
                discarded = bytes(self.buffer[:header_idx])
                del self.buffer[:header_idx]
                log.warning(f"Discarded {header_idx} bytes before header: {hexstr(discarded)}")

            if len(self.buffer) < 4:
                # Have header but not enough for length field
                break

            # Read packet length (LE, bytes 2-3)
            pkt_len = read_le16(self.buffer, 2)

            if pkt_len < 10 or pkt_len > 1024:
                log.warning(f"Abnormal length: {pkt_len}, discarding header")
                del self.buffer[:2]
                continue

            if len(self.buffer) < pkt_len:
                # Incomplete packet, wait for more data
                break

            # Extract complete packet
            packet_data = bytes(self.buffer[:pkt_len])
            del self.buffer[:pkt_len]

            # Parse
            parsed = parse_packet(packet_data)
            if parsed:
                packets.append(parsed)
            else:
                log.warning(f"Packet parse failed: {hexstr(packet_data)}")

        return packets


# ─── BMS Client (high-level API) ──────────────────────────────────

class BMSClient:
    """
    High-level client for communicating with Anker BMS devices.

    Usage:
        client = BMSClient("COM3")
        client.connect()
        info = client.get_all_info()
        print(f"SN: {info.serial_number}, SOC: {info.soc}%")
        client.disconnect()
    """

    def __init__(self, port: str, baudrate: int = SERIAL_BAUD, timeout: float = TIMEOUT):
        self.port = port
        self.baudrate = baudrate
        self.timeout = timeout
        self._serial = None
        self._parser = FrameParser()
        self._packet_handlers: list = []  # one-shot handlers for query-response

    # ── Serial I/O ──────────────────────────────────────────────

    def connect(self):
        """Open serial port and prepare for communication."""
        try:
            import serial
        except ImportError:
            raise ImportError("pyserial is required: pip install pyserial")

        self._serial = serial.Serial(
            port=self.port,
            baudrate=self.baudrate,
            bytesize=serial.EIGHTBITS,
            parity=serial.PARITY_NONE,
            stopbits=serial.STOPBITS_ONE,
            timeout=0.1,
        )
        log.info(f"Connected to {self.port} @ {self.baudrate}bps")
        self._parser = FrameParser()

    def disconnect(self):
        """Close serial port."""
        if self._serial and self._serial.is_open:
            self._serial.close()
            log.info("Disconnected")

    def is_connected(self) -> bool:
        return self._serial is not None and self._serial.is_open

    def _write(self, data: bytes):
        """Write raw bytes to serial port."""
        if not self._serial or not self._serial.is_open:
            raise RuntimeError("Not connected")
        self._serial.write(data)
        log.info(f"Sent: {hexstr(data)}")

    def _read_loop(self, timeout: float, expected_opcode: int) -> ParsedPacket:
        """
        Read from serial until expected opcode is received or timeout.
        All other parsed packets are discarded during wait.
        """
        deadline = time.time() + timeout
        while time.time() < deadline:
            remaining = deadline - time.time()
            self._serial.timeout = max(0.01, remaining)

            chunk = self._serial.read(1024)
            if chunk:
                packets = self._parser.feed(chunk)
                for pkt in packets:
                    log.info(f"Received opcode: 0x{pkt.opcode:03X} (len={pkt.length})")
                    if pkt.opcode == expected_opcode:
                        return pkt

        raise TimeoutError(f"Timeout waiting for opcode 0x{expected_opcode:03X}")

    def send_query(self, command: bytes, expected_ack: int, timeout: float = None) -> ParsedPacket:
        """Send a command and wait for the matching ACK response."""
        if timeout is None:
            timeout = self.timeout

        self._write(command)
        return self._read_loop(timeout, expected_ack)

    # ── High-level Commands ──────────────────────────────────────

    def get_all_info(self, locale: str = "CN", app_user_id: str = "WEB_USER_001") -> DeviceInfo:
        """Request full device information. Returns DeviceInfo dataclass."""
        cmd = build_get_all_info(locale, app_user_id)
        resp = self.send_query(cmd, Opcode.GET_ALL_INFO_ACK, 5.0)
        return decode_device_info(resp.data, device_id=app_user_id, raw=resp.raw)

    def calibrate_rtc(self) -> bool:
        """Synchronize device RTC with system time."""
        cmd = build_rtc_calibration()
        resp = self.send_query(cmd, Opcode.RTC_CALIBRATION_ACK, 5.0)
        log.info("RTC calibration successful")
        return True

    def read_anomaly_records(
        self,
        count: int = 1,
        pagesize: int = 10,
        fetch_all: bool = False,
        start_index: int = 0,
    ) -> dict:
        """
        Read anomaly/fault records from device.
        Supports pagination. Set fetch_all=True page by page automatically.
        """
        cmd = build_get_anomaly_records(count, pagesize, fetch_all, start_index)
        resp = self.send_query(cmd, Opcode.GET_ANOMALY_RECORDS_ACK, 5.0)
        return decode_anomaly_response(resp.data, raw=resp.raw)

    def get_all_anomaly_records(self, pagesize: int = 10) -> list:
        """Fetch all anomaly records by looping through pages."""
        all_records = []
        has_more = True
        last_idx = -1

        for loop in range(20):
            if not has_more:
                break
            result = self.read_anomaly_records(
                count=1, pagesize=pagesize, fetch_all=has_more, start_index=last_idx + 1
            )
            if result["records"]:
                all_records.extend(result["records"])
            has_more = result["has_more"]
            if result["records"]:
                recovered_last = result["last_index"] if result["last_index"] >= 0 else last_idx
                last_idx = max(last_idx, recovered_last + len(result["records"]) - 1)
            log.info(f"Page {loop + 1}: {len(result['records'])} records, hasMore={has_more}")

        return all_records

    def _drain_buffer(self, drain_time: float = 0.3):
        """Drain serial buffer to discard pending background packets (e.g. 0x310 periodic reports)."""
        deadline = time.time() + drain_time
        flushed = 0
        while time.time() < deadline:
            remaining = deadline - time.time()
            self._serial.timeout = max(0.01, remaining)
            chunk = self._serial.read(1024)
            if chunk:
                flushed += len(chunk)
                self._parser.feed(chunk)  # consume and discard
        if flushed:
            log.debug(f"Drained {flushed} bytes from serial buffer")

    @staticmethod
    def _classify_response(cmd_opcode: int, resp_opcode: int) -> str:
        """Classify a response opcode relative to the command."""
        if resp_opcode == 0x000:
            return "NOISE"       # parser artifact
        if resp_opcode == Opcode.DEVICE_STATUS_REPORT:
            return "BACKGROUND"  # periodic status report, not a response to our cmd
        if resp_opcode == cmd_opcode + 0x800:
            return "ACK"         # true ACK (e.g. 0x200 → 0xA00)
        if 0xA00 <= resp_opcode <= 0xBFF:
            return "ACK_LIKE"    # looks like an ACK-range opcode but different offset
        return "UNKNOWN"

    def scan_opcodes(
        self,
        start: int = 0x200,
        end: int = 0x3FF,
        timeout: float = 0.6,
        verbose: bool = True,
    ) -> dict:
        """
        Safely probe opcodes in a range. Sends each opcode with minimal
        TLV payload (no write operations). Filters out background noise
        (0x310 periodic reports, 0x000 parser artifacts).

        Returns dict with keys: 'hits' (real responses), 'background' (count), 'noise' (count).
        """
        hits = []
        background_count = 0
        noise_count = 0
        payload = tlv_u(161, bytes([32]))  # minimal safe payload

        # Drain buffer before starting, to clear pending 0x310 from device
        self._drain_buffer(0.3)

        for opcode in range(start, end + 1):
            pkt = build_packet(opcode, payload)
            self._write(pkt)

            # Listen for any response in a short window
            deadline = time.time() + timeout
            real_responses = []
            noise = 0
            bg = 0

            while time.time() < deadline:
                remaining = deadline - time.time()
                self._serial.timeout = max(0.01, remaining)
                chunk = self._serial.read(1024)
                if chunk:
                    packets = self._parser.feed(chunk)
                    for p in packets:
                        kind = self._classify_response(opcode, p.opcode)
                        if kind == "BACKGROUND":
                            bg += 1
                        elif kind == "NOISE":
                            noise += 1
                        else:
                            real_responses.append((p, kind))

            background_count += bg
            noise_count += noise

            if real_responses:
                for p, kind in real_responses:
                    hits.append((opcode, p.opcode, kind, hexstr(p.raw)))
                    if verbose:
                        label = {"ACK": "+ACK", "ACK_LIKE": "?ACK", "UNKNOWN": "!UNK"}.get(kind, kind)
                        print(
                            f"  {label:5s} cmd=0x{opcode:03X} -> resp=0x{p.opcode:03X} "
                            f"(len={p.length}) data={hexstr(p.data[:32])}"
                            f"{'...' if len(p.data) > 32 else ''}"
                        )
            else:
                if verbose:
                    bg_msg = f" [bg={bg}]" if bg else ""
                    n_msg = f" [noise={noise}]" if noise else ""
                    print(f"  .      cmd=0x{opcode:03X} -> no real response{bg_msg}{n_msg}")

            time.sleep(0.02)  # inter-packet gap

        return {"hits": hits, "background": background_count, "noise": noise_count}

    def send_raw_command(self, opcode: int, payload: bytes = b"", ack_timeout: float = 2.0):
        """
        Send a custom opcode command with arbitrary raw payload.
        Returns dict with 'real' and 'background' response lists.
        Filters out 0x310 background noise and 0x000 parser artifacts.
        """
        if not payload:
            payload = tlv_u(161, bytes([32]))

        # Drain before sending
        self._drain_buffer(0.3)

        pkt = build_packet(opcode, payload)
        log.info(f"Sending custom cmd 0x{opcode:03X}: {hexstr(pkt)}")
        self._write(pkt)

        deadline = time.time() + ack_timeout
        real_responses = []
        background_responses = []

        while time.time() < deadline:
            remaining = deadline - time.time()
            self._serial.timeout = max(0.01, remaining)
            chunk = self._serial.read(1024)
            if chunk:
                packets = self._parser.feed(chunk)
                for p in packets:
                    kind = self._classify_response(opcode, p.opcode)
                    if kind in ("BACKGROUND", "NOISE"):
                        background_responses.append(p)
                    else:
                        real_responses.append(p)
                        label = {"ACK": "+ACK", "ACK_LIKE": "?ACK", "UNKNOWN": "!UNK"}.get(kind, kind)
                        log.info(
                            f"  {label} opcode=0x{p.opcode:03X} len={p.length} "
                            f"data={hexstr(p.data[:48])}{'...' if len(p.data) > 48 else ''}"
                        )

        if background_responses:
            log.info(f"  (filtered {len(background_responses)} background/noise packets)")
        if not real_responses:
            log.warning(f"No real response to opcode 0x{opcode:03X} within {ack_timeout}s")

        return {"real": real_responses, "background": background_responses}

    def read_raw_stream(self, callback, duration: float = 10.0):
        """
        Continuously read and parse frames for a specified duration.
        Calls callback(parsed_packet) for each parsed frame.
        Useful for monitoring real-time DEVICE_STATUS_REPORT (0x310).
        """
        log.info(f"Starting raw stream read for {duration}s...")
        deadline = time.time() + duration

        while time.time() < deadline:
            remaining = deadline - time.time()
            self._serial.timeout = max(0.01, remaining)

            chunk = self._serial.read(1024)
            if chunk:
                packets = self._parser.feed(chunk)
                for pkt in packets:
                    callback(pkt)

        log.info("Stream read complete")


# ─── CLI ──────────────────────────────────────────────────────────

def main():
    import argparse

    parser = argparse.ArgumentParser(description="Anker BMS Protocol Client")
    parser.add_argument("port", help="Serial port (e.g. COM3, /dev/ttyUSB0)")
    parser.add_argument("--get-info", action="store_true", help="Get device info (0x200)")
    parser.add_argument("--rtc", action="store_true", help="Calibrate RTC (0x2A1)")
    parser.add_argument("--anomaly", action="store_true", help="Read anomaly records (0x2A2)")
    parser.add_argument("--anomaly-all", action="store_true", help="Read all anomaly records")
    parser.add_argument("--monitor", type=float, default=0, help="Monitor real-time status for N seconds")
    parser.add_argument("--scan", type=str, default="", help="Scan opcode range, e.g. '0x200-0x210' or '0x300' for single")
    parser.add_argument("--probe", type=str, default="", help="Probe a specific custom opcode, e.g. '0x300'")
    parser.add_argument("--baud", type=int, default=SERIAL_BAUD, help="Baud rate")
    parser.add_argument("--locale", default="CN", help="Locale code")
    parser.add_argument("--user-id", default="WEB_USER_001", help="App user ID")
    parser.add_argument("--raw", action="store_true", help="Show raw hex of all packets")

    args = parser.parse_args()

    if args.raw:
        logging.getLogger("bms").setLevel(logging.DEBUG)

    client = BMSClient(args.port, baudrate=args.baud)

    try:
        client.connect()

        if args.scan:
            log.info(f"=== SCANNING OPCODES: {args.scan} ===")
            if "-" in args.scan:
                parts = args.scan.split("-")
                start = int(parts[0], 16) if parts[0].startswith("0x") else int(parts[0], 16)
                end = int(parts[1], 16) if parts[1].startswith("0x") else int(parts[1], 16)
            else:
                start = int(args.scan, 16) if args.scan.startswith("0x") else int(args.scan, 16)
                end = start
            print(f"Scanning opcodes 0x{start:03X} - 0x{end:03X} ...")
            result = client.scan_opcodes(start, end)
            total = end - start + 1
            print(f"\nScan complete: {len(result['hits'])} real hit(s) from {total} probes.")
            print(f"  (filtered {result['background']} background 0x310 + {result['noise']} parser noise)")
            for cmd, resp, kind, raw in result["hits"]:
                label = {"ACK": "ACK", "ACK_LIKE": "ACK-like", "UNKNOWN": "UNKNOWN"}.get(kind, kind)
                print(f"  cmd=0x{cmd:03X} -> resp=0x{resp:03X} [{label}]")
            return

        if args.probe:
            opcode = int(args.probe, 16) if args.probe.startswith("0x") else int(args.probe, 16)
            log.info(f"=== PROBING OPCODE 0x{opcode:03X} ===")
            print(f"Probing opcode 0x{opcode:03X} ...")
            result = client.send_raw_command(opcode)
            if result["real"]:
                print(f"Got {len(result['real'])} real response(s):")
                for p in result["real"]:
                    kind = client._classify_response(opcode, p.opcode)
                    label = {"ACK": "+ACK", "ACK_LIKE": "?ACK", "UNKNOWN": "!UNK"}.get(kind, kind)
                    print(f"  {label} opcode=0x{p.opcode:03X} len={p.length} data={hexstr(p.data[:64])}")
            else:
                print(f"No real response (device doesn't recognize 0x{opcode:03X})")
            if result["background"]:
                print(f"  (filtered {len(result['background'])} background/noise packets)")
            return

        if args.get_info or (not args.rtc and not args.anomaly and not args.anomaly_all and not args.monitor):
            log.info("=== GET_ALL_INFO (0x200) ===")
            info = client.get_all_info(args.locale, args.user_id)
            print(f"\nDevice Info:")
            print(f"  Serial Number:  {info.serial_number}")
            print(f"  Product Model:  {info.product_model}")
            print(f"  Battery Model:  {info.battery_model}")
            print(f"  Brand:          {info.brand}")
            print(f"  Series/Parallel:{info.series_count}S/{info.parallel_count}P")
            print(f"  Total Voltage:  {info.total_voltage} mV")
            print(f"  Current:        {info.current} mA ({'charging' if info.is_charging else 'discharging/idle'})")
            print(f"  Temperature:    {info.temperature:.1f}°C (max={info.temperature_max:.1f}, min={info.temperature_min:.1f})")
            print(f"  SOC:            {info.soc:.2f}%")
            print(f"  SOH:            {info.soh}%")
            print(f"  Capacity:       {info.capacity} mAh (FCC)")
            print(f"  Remaining:      {info.remaining_capacity} mAh (RM)")
            print(f"  Cycle Count:    {info.cycle_count}")
            if info.cells:
                cell_str = " | ".join(f"C{c.index}: {c.voltage}mV" for c in info.cells)
                print(f"  Cells:          {cell_str}")
            if info.battery_codes:
                for i, code in enumerate(info.battery_codes, 1):
                    print(f"  Battery {i} Code: {code}")

        if args.rtc:
            log.info("=== RTC_CALIBRATION (0x2A1) ===")
            client.calibrate_rtc()

        if args.anomaly:
            log.info("=== GET_ANOMALY_RECORDS (0x2A2) ===")
            result = client.read_anomaly_records()
            print(f"\nAnomaly Records: {len(result['records'])} found (total={result['total_count']})")
            for r in result["records"]:
                ts = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(r.fault_time))
                print(f"  [{ts}] code=0x{r.fault_code:X} temp={r.temperature}°C voltage={r.total_voltage}mV")

        if args.anomaly_all:
            log.info("=== GET_ALL_ANOMALY_RECORDS ===")
            records = client.get_all_anomaly_records()
            print(f"\nAll Anomaly Records: {len(records)} found")
            for r in records:
                ts = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(r.fault_time))
                print(f"  [{ts}] code=0x{r.fault_code:X}")

        if args.monitor > 0:
            log.info(f"=== MONITORING {args.monitor}s ===")

            def on_packet(pkt):
                if pkt.opcode == Opcode.DEVICE_STATUS_REPORT:
                    data = decode_status_report(pkt.data, raw=pkt.raw)
                    print(
                        f"\rSOC={data.get('soc', 0):.1f}% "
                        f"V={data.get('total_voltage', 0)}mV "
                        f"I={data.get('current', 0)}mA "
                        f"T={data.get('temperature', 0):.1f}°C "
                        f"Cycles={data.get('cycle_count', 0)}  ",
                        end="",
                    )
                elif pkt.opcode == Opcode.GET_ALL_INFO_ACK:
                    info = decode_device_info(pkt.data, raw=pkt.raw)
                    print(f"\nDevice: {info.serial_number} SOC={info.soc:.1f}%")
                else:
                    log.info(f"Unknown opcode: 0x{pkt.opcode:03X}")

            client.read_raw_stream(on_packet, duration=args.monitor)
            print()

    except Exception as e:
        log.error(f"Error: {e}")
        raise
    finally:
        client.disconnect()


if __name__ == "__main__":
    main()
