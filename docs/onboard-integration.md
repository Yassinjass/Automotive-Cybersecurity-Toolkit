# Onboard Integration Plan

This project is now structured as a real-time dashboard plus Python data bridge.

## Current Runtime

```text
Browser Dashboard
        |
Server-Sent Events / HTTP
        |
Python Backend
        |
SimulatorCanAdapter
```

## Company Bench Runtime

```text
Browser Dashboard
        |
Server-Sent Events / HTTP
        |
Python Backend
        |
python-can Adapter
        |
CANable / PCAN / Kvaser / Vector / SocketCAN
        |
Bench ECU or CAN Simulator
```

## Adapter Contract

The frontend expects frames in this shape:

```json
{
  "type": "frame",
  "frame": {
    "timestamp": "12:30:01",
    "id": "7E0",
    "source": "gateway",
    "signal": "uds-request",
    "dlc": 8,
    "data": ["22", "F1", "90", "00", "00", "00", "00", "00"]
  }
}
```

## Example Future python-can Adapter

```python
import can

class PythonCanAdapter:
    def __init__(self, channel="can0", bustype="socketcan"):
        self.bus = can.interface.Bus(channel=channel, bustype=bustype)

    def frames(self):
        while True:
            msg = self.bus.recv(timeout=1.0)
            if msg is None:
                continue
            yield {
                "type": "frame",
                "frame": {
                    "timestamp": time.strftime("%H:%M:%S"),
                    "id": f"{msg.arbitration_id:X}",
                    "source": "can-interface",
                    "signal": "live-can",
                    "dlc": msg.dlc,
                    "data": [f"{byte:02X}" for byte in msg.data],
                },
            }
```

## Safety Controls To Add Before Real ECU Use

- Passive capture mode by default.
- Disable active UDS requests unless a manager-approved test profile is loaded.
- Add allowlists for CAN IDs and UDS services.
- Add audit logs for every diagnostic request.
- Add clear visual state for `Passive`, `Bench Test`, and `Active Diagnostic` modes.
- Add emergency stop for diagnostic transmission.
