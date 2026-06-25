# Automotive Cybersecurity Toolkit

A self-contained browser dashboard for demonstrating automotive cybersecurity concepts:

- Simulated ECU/CAN communication
- Live CAN sniffer and packet log
- UDS diagnostic client with ISO 14229 service decoding
- ECU profiles with diagnostic session, security level, lockout, DID, and DTC state
- Security Access seed/key workflow with failed-key delay behavior
- DID and DTC modules for ReadDataByIdentifier, ReadDTCInformation, and ClearDiagnosticInformation demos
- ISO-TP multi-frame response reconstruction demo
- Attack lab for CAN flood, replay, ID spoofing, and diagnostic abuse
- Detection alerts for UDS abuse, session escalation, DTC clearing, Security Access probing, firmware download behavior, replay, spoofing, and floods
- Scanner findings and assessment-style report export
- Text report generation and export

## Run

### Option 1: Real-time backend demo

```powershell
python backend.py --host 127.0.0.1 --port 8000
```

Open:

```text
http://127.0.0.1:8000
```

Then click `Connect Live Backend`. This starts a real-time Server-Sent Events stream from the Python backend into the dashboard.

### Option 2: Frontend-only simulator

Open `index.html` in a browser, or serve the folder:

```powershell
python -m http.server 5173 --bind 127.0.0.1
```

Open:

```text
http://127.0.0.1:5173/index.html
```

## Notes

This is an educational and pilot-ready simulator. It includes a real-time Python streaming backend today. To connect a real ECU or bench network, replace `SimulatorCanAdapter` in `backend.py` with a `python-can` adapter for SocketCAN, PCAN, CANable, Vector, Kvaser, or another approved interface.

For a manager demo, see `docs/manager-demo.md`.
