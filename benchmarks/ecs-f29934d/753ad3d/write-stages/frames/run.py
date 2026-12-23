from types import SimpleNamespace
from bench_efficiency import measure
import json
a=SimpleNamespace(rate=250,seconds=60,warmup=30,clients=8,write_every=10,trace_latency=True)
print(json.dumps(measure("k","./k3s",a)))
