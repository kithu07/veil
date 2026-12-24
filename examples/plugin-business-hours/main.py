"""Registers the plugin in a separate process and shows it tightening an "allow"."""
import sys
from pathlib import Path

from governance_os import ConsentRequired, Governance, ProcessPlugin

governance = Governance(mode="memory", on_ask="raise", policy={"id": "p", "permissions": {"*": "allow"}})
plugin = ProcessPlugin([sys.executable, str(Path(__file__).with_name("plugin.py"))])
governance.register_plugin(plugin, grant=["decide"], config={"start": 9, "end": 17, "hour": 22})
publish = governance.protect_tool(lambda: "published", name="site.publish")
read = governance.protect_tool(lambda: "page text", name="site.read")
print("read:", read())
try:
    publish()
except ConsentRequired as exc:
    print("publish:", exc.message)
governance.close()
