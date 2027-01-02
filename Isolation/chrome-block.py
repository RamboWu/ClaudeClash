"""Generate a separate, removable user profile. Never modify existing policies."""
import plistlib
import sys
import uuid
from pathlib import Path
import re

source = Path(__file__).resolve().parents[1] / 'Filter' / 'Decision.swift'
line = next(x for x in source.read_text().splitlines() if 'static let domains =' in x)
domains = re.findall(r'"([a-z0-9.-]+)"', line)
assert set(domains) == {'claude.ai', 'claude.com', 'anthropic.com', 'claudeusercontent.com'}
def payload(kind, suffix):
    identity = 'local.claudeclash.chrome.quarantine' + suffix
    return dict(PayloadType=kind, PayloadIdentifier=identity, PayloadVersion=1,
                PayloadUUID=str(uuid.uuid5(uuid.NAMESPACE_DNS, identity)).upper(),
                PayloadDisplayName='ClaudeClash · Chrome 目标网站锁定')
inner = payload('com.apple.ManagedClient.preferences', '.settings')
inner['PayloadContent'] = {'com.google.Chrome': {'Forced': [
    {'mcx_preference_settings': {'URLBlocklist': domains}}]}}
profile = payload('Configuration', '')
profile.update(PayloadContent=[inner], PayloadScope='User', PayloadRemovalDisallowed=False,
               PayloadDescription='始终阻止 Chrome 导航至以下域名及子域，包括代理正常时。移除此描述文件可撤销。' + ', '.join(domains))
with open(sys.argv[1], 'xb') as f:
    plistlib.dump(profile, f)
