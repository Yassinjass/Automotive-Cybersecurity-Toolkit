# Manager Demonstration Guide

Use this guide to present the toolkit as a practical company pilot, not just a student-style simulator.

## Demo Goal

Show that the dashboard can monitor live CAN/UDS activity, decode diagnostic behavior, detect misuse, and produce a report that a security team or vehicle validation team can use.

## Setup

1. Open PowerShell in the project folder.
2. Start the real-time backend:

```powershell
python backend.py --host 127.0.0.1 --port 8000
```

3. Open:

```text
http://127.0.0.1:8000
```

4. Click `Connect Live Backend`.

## Suggested Talk Track

Start with:

"This is an automotive cybersecurity monitoring and diagnostic toolkit. Think of it as a focused dashboard for CAN traffic, UDS diagnostics, attack detection, and report generation. The current demo uses a real-time Python backend, and the adapter layer can be connected to real CAN hardware for a bench ECU pilot."

## Demo Flow

1. Show the live dashboard.
   - Point out `Frames Captured`, `Bus Load`, `Alerts`, and ECU state.
   - Explain that frames are being streamed in real time from the backend.

2. Show CAN Sniffer.
   - Filter by `7E` to show diagnostic IDs.
   - Explain CAN ID, DLC, data bytes, source, decoded signal, and severity.

3. Show UDS Client.
   - Select `Gateway`.
   - Send `0x22 Read Data by Identifier` with payload `F1 90`.
   - Explain DID/VIN-style data extraction.

4. Show Security Access.
   - Select service `0x27`.
   - Send payload `01` to request a seed.
   - Then try an incorrect key with payload `02` and any wrong key.
   - Explain failed-key lockout, rate limiting, and why this matters.

5. Show UDS Abuse Detection.
   - Click `UDS Abuse`.
   - Show alerts for Security Access probing, dangerous services, DTC clearing, Routine Control, and Request Download.

6. Show Scanner.
   - Click `Run Scan`.
   - Explain that it summarizes exposed services, non-default sessions, unlocked states, dangerous services, and current evidence.

7. Show Report Generator.
   - Explain that the report gives an audit trail: observed services, ECU state, alerts, evidence, and mitigations.
   - Click `Export Report`.

## What To Say If Asked "Is This Real?"

"The current version is real-time and has a backend data bridge. For safety, this demo uses a simulated CAN adapter. The backend is designed so the adapter can be replaced with a hardware interface using `python-can`. That means the same dashboard can be connected to a CANable, PCAN, Kvaser, Vector, or SocketCAN setup during a controlled bench pilot."

## Company Pilot Plan

Phase 1: Bench Demo
- Connect to a test ECU or CAN simulator.
- Capture passive CAN traffic.
- Validate UDS decoding and reporting.

Phase 2: Controlled Diagnostic Testing
- Add approved UDS request profiles.
- Add ECU-specific DID and DTC databases.
- Add role-based access for risky services.

Phase 3: Security Validation
- Detect Security Access probing.
- Detect unauthorized session changes.
- Detect DTC clearing and firmware download services.
- Export assessment reports for vehicle security reviews.

Phase 4: Production Hardening
- Add authentication.
- Add encrypted audit logs.
- Add database persistence.
- Add hardware adapter configuration.
- Add safe allowlists for approved diagnostic actions.

## Important Safety Note

Do not connect this tool to an in-vehicle network or company bench ECU without written approval, a safe test plan, and a read-only/passive configuration for initial testing.
