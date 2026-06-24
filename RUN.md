# Run

## uv

```bash
uv sync
uv run bms-cli COM3 --get-info
uv run bms-cli COM3 --scan 0x200-0x210
uv run bms-cli COM3 --probe 0x2C4
```

## pip

```bash
pip install -r requirements.txt
python bms_client.py COM3 --get-info
python bms_client.py COM3 --scan 0x200-0x210
python bms_client.py COM3 --probe 0x2C4
```

Warning: avoid opcode 0x2BB; it disconnects/resets the device.

