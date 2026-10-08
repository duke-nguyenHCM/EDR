#!/usr/bin/env python3
"""Fails if any YAML file contains duplicate mapping keys (invalid YAML that
different Sigma tools would interpret differently)."""
import sys
import pathlib
import yaml


class StrictLoader(yaml.SafeLoader):
    pass


def construct_mapping(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key '{key}'", key_node.start_mark)
        seen.add(key)
    return loader.construct_mapping_orig(node, deep)


StrictLoader.construct_mapping_orig = yaml.SafeLoader.construct_mapping
StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
                             lambda l, n: construct_mapping(l, n))

bad = 0
for root in sys.argv[1:]:
    for path in sorted(pathlib.Path(root).rglob("*.y*ml")):
        try:
            list(yaml.load_all(path.read_text(encoding="utf-8"), Loader=StrictLoader))
        except yaml.YAMLError as e:
            bad += 1
            print(f"{path}: {e}")
print("ok" if bad == 0 else f"{bad} file(s) with errors")
sys.exit(1 if bad else 0)
