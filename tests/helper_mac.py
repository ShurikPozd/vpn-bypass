# Помощник для Mac (mac/service.py) для тестов: свой порт и папка, маршруты системы и DNS не трогает.
import importlib.util, json, os, sys
port, root, dns = int(sys.argv[1]), sys.argv[2], json.loads(sys.argv[3])
here = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('service', os.path.join(here, '..', 'mac', 'service.py'))
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)
s.PORT, s.ROOT = port, root
s.DATA_FILE, s.LOG_FILE = os.path.join(root, 'bypass.json'), os.path.join(root, 'bypass.log')
s.PRIVATE_SET = s.RangeSet(s.PRIVATE_NETS)
s.resolve = lambda h, *a: list(dns.get(h, []))
s.only_ipv6 = lambda h: False
s.get_geo = lambda ip: None
s.chown_like_root_dir = lambda p: None
s.test_site = lambda h, timeout=8: {'ok': True, 'routes': []}
s.set_prefixes = lambda sid: ['142.250.0.0/15', '74.125.0.0/16', '8.8.8.0/24']


def sync():
    s.APPLIED.clear()
    s.APPLIED.update({p: 'test' for p in s.wanted_prefixes()})
    s.APPLIED_IDX = s.RangeSet(s.APPLIED)
    with open(os.path.join(root, 'wanted.json'), 'w') as f:
        json.dump(sorted(s.APPLIED), f)


s.sync_routes = sync
s.snapshot = lambda: {'entries': s.ENTRIES, 'exclude': s.EXCLUDE}
s.ENTRIES, s.EXCLUDE = s.load_data()
s.drop_google_entries()
sync()
s.Server(('127.0.0.1', port), s.Handler).serve_forever()
