# Automotive Cybersecurity Toolkit

A self-contained browser dashboard for demonstrating automotive cybersecurity concepts:

- Simulated ECU/CAN communication
- Live CAN sniffer and packet log
- UDS-style diagnostic client
- Attack lab for CAN flood, replay, ID spoofing, and diagnostic abuse
- Detection alerts and scanner findings
- Text report generation and export

## Run

Open `index.html` in a browser.

No package installation or build step is required.

## Notes

This is an educational simulator. It does not send traffic to real CAN hardware yet, but the UI and data model are shaped so a future bridge can feed frames from SocketCAN, PCAN, CANable, or a Python backend.
