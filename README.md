# VoiceConnect MVP (Phase 1)

A ₹0-cost local MVP for a **1-on-1 paid audio + text chat platform** using a **Host/Creator model** (India / INR).

## Features Included
- **Caller & Host roles:** Callers start with ₹100 demo balance and can simulate ₹99 / ₹299 / ₹499 top-ups.
- **Random or Direct Host Calling:** Filter random matches by gender or pick any online host.
- **Live P2P WebRTC Audio + Text Chat:** Real-time browser audio (with graceful fallback to text chat if mic is unavailable).
- **Per-minute INR Billing:** Server-side 10-second billing ticks (40% host share, 60% platform margin).

## How to Run
1. Install **Node.js (LTS)** from https://nodejs.org if not already installed.
2. Open a terminal in this folder and run:
   ```bash
   npm install
   npm start
   ```
3. Open `http://localhost:3000` in **two browser tabs** (one as **Caller**, one as **Host**) to test a live call.
