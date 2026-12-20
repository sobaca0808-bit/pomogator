import pathlib,re
def pins(p):
    return dict(re.findall(r"^\s*([^\s]+)\s+(v\d[^\s]+)(?:\s|$)",pathlib.Path(p).read_text(),re.M))
before,after=pins("go.mod.before"),pins("go.mod")
changes={key:(value,after.get(key)) for key,value in before.items() if after.get(key)!=value}
assert not changes,changes
assert after.get("gvisor.dev/gvisor")=="v0.0.0-20260122175437-89a5d21be8f0"
print("All prior Go dependency versions retained; newly required indirect modules",sorted(after.keys()-before.keys()))
