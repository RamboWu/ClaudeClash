# Independent network test on macOS

This is an opt-in, disruptive test on a Mac with Clash Verge, LuLu, the
standalone fixture and Chrome policies already installed. Never start a
test on a remote-only connection without a tested local recovery path.
The test temporarily removes the current system proxy and TUN when
Verge quits. Other software can use its ordinary direct route then.

The installed client stores an encrypted local profile. To provision
initial proxy addresses while working encrypted DNS is available, use
`--prepare-bootstrap` from a trusted build. Only eligible TLS nodes are
resolved. The addresses are stored separately in bootstrap-v1.enc,
authenticated with a context distinct from the profile. The endpoint
addresses need to be refreshed if the provider rotates them. The original
hostname remains the TLS identity. The first connection requires a valid
bootstrap address. A failed bootstrap never enables the protected target.

Build the fixture with a known CC_PROBE_SHA256 and a fresh private
directory under Library/Application Support/ClaudeClash. Run stage.sh
with that directory. The field executable is for testing only. Do not
install it over the release build. In that directory, run run.py setup
with /usr/bin/python3 and confirm drill-restored before using capture.py
--start. The short-lived administrator job uses system tools to count
filtered packets. It does not run any staged application as root.
The capture starts the two user LaunchAgents only after all capture
monitors are armed. Check real-result, real-restored and capture.log
separately. Unload the three one-shot jobs with launchctl bootout after
verifying recovery.

The DNS filters cover ccprobe-prefixed DNS questions over IPv4 UDP and
TCP, with the question at the expected offset. They do not inspect the
contents of encrypted DNS, packets split across TCP segments or IPv6
extension chains. HTTPS SYN counts on en1 are a positive control only.
The WebRTC test in the isolated Chrome profile checks one specific STUN
server, with no extensions. Navigation tests use a loopback-only stub.
They do not prove that every page in the user's regular browser has the
same behavior. The field test never installs or launches Claude.
