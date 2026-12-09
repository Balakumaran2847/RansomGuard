# Protocol: validating against independent / real ransomware (Step 4)

I (the assistant) did not download or execute real ransomware. This protocol is for you to run
**with your supervisor's written approval**, in an isolated lab. Skip to Option A if unsure.

## Option A (recommended, safe): independent attack emulation
Use tools written by someone else, not by us:
* **Atomic Red Team - T1486 "Data Encrypted for Impact"** (open source, MITRE ATT&CK-mapped).
  Run the T1486 atomic tests inside the VM against a test folder; they encrypt files with
  7-Zip/openssl/PowerShell in the way real ransomware does.
* Any other vendor/open-source ransomware *simulator* that only touches a chosen folder.
Point `run_live.py` at that folder and record detection (see "What to record").

## Option B (advanced, needs approval): real samples in an isolated VM
1. **Approval.** Get written supervisor / department approval. Never use your own laptop's real files.
2. **Lab VM.** Windows 10/11 VM (VirtualBox/VMware). Network adapter set to **Host-only or disconnected**.
   Disable shared folders, clipboard sharing, drag-and-drop. Take a **clean snapshot**.
3. **Samples.** Obtain only from reputable research repositories (e.g. MalwareBazaar, with an account),
   prefer well-known families and note the SHA-256. Transfer into the VM as a password-protected zip.
4. **Install** Python + this project inside the VM (offline wheel install or before disconnecting).
5. **Bait folder.** Create `C:\bait` with ~200 dummy documents. Point the guard at it.
6. Run `python run_live.py C:\bait 120 --dry-run` first (detect only) and execute the sample.
   Then revert snapshot and repeat WITHOUT `--dry-run` to test termination.
7. **Revert to the clean snapshot** after every run. Never copy files out of the VM except logs/screenshots.
Note: real samples may delete shadow copies, kill security tools, or spread; hence isolation is mandatory.

## What to record (for the report)
sample/tool name + SHA-256, detected (Y/N), seconds until alert, files encrypted before termination,
whether the process was terminated, false alarms in the 5 minutes before the attack, screenshots.
Report failures honestly - a missed variant with an explanation is a valid result.
