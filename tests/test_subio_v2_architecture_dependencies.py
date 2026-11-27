import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DOMAIN_FILES = (
    *sorted((REPO_ROOT / "src" / "subio_v2" / "core").glob("*.py")),
    *sorted((REPO_ROOT / "src" / "subio_v2" / "protocols").rglob("*.py")),
)
RULES_FILES = tuple(sorted((REPO_ROOT / "src" / "subio_v2" / "rules").glob("*.py")))

FORBIDDEN_IMPORTS = (
    "os",
    "pathlib",
    "requests",
    "subprocess",
    "tempfile",
    "urllib",
    "subio_v2.capabilities",
    "subio_v2.clash",
    "subio_v2.infrastructure",
    "subio_v2.emitter",
    "subio_v2.parser",
    "subio_v2.adapters",
    "subio_v2.workflow",
)


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    return modules


def _is_forbidden(module: str) -> bool:
    if module == "urllib.parse":
        return False
    return any(
        module == prefix or module.startswith(f"{prefix}.")
        for prefix in FORBIDDEN_IMPORTS
    )


def test_domain_does_not_depend_on_application_or_infrastructure():
    violations = {
        str(path.relative_to(REPO_ROOT)): sorted(
            module for module in _imports(path) if _is_forbidden(module)
        )
        for path in DOMAIN_FILES
    }
    violations = {path: modules for path, modules in violations.items() if modules}

    assert violations == {}


def test_protocol_codecs_do_not_import_the_registry_or_peer_codecs():
    violations = {}
    adapters = REPO_ROOT / "src" / "subio_v2" / "adapters"
    for family in ("clash_family", "surge", "singbox", "links"):
        prefix = f"subio_v2.adapters.{family}.codecs"
        for path in (adapters / family / "codecs").glob("*.py"):
            if path.name.startswith("_"):
                continue
            forbidden = {
                module
                for module in _imports(path)
                if module == prefix
                or (
                    module.startswith(f"{prefix}.")
                    and not module.removeprefix(f"{prefix}.").startswith("_")
                )
            }
            if forbidden:
                violations[str(path.relative_to(REPO_ROOT))] = sorted(forbidden)

    assert violations == {}


def test_top_level_directory_boundaries_are_explicit():
    root = REPO_ROOT / "src" / "subio_v2"
    actual = {
        path.name
        for path in root.iterdir()
        if path.is_dir() and path.name != "__pycache__"
    }
    assert actual == {
        "adapters",
        "core",
        "infrastructure",
        "protocols",
        "rules",
        "workflow",
    }
    assert {
        path.name
        for path in (root / "adapters").iterdir()
        if path.is_dir() and path.name != "__pycache__"
    } == {"clash_family", "links", "singbox", "subio", "surge"}


def test_node_and_rules_models_do_not_import_each_other():
    nodes_imports = _imports(REPO_ROOT / "src" / "subio_v2" / "core" / "nodes.py")
    rules_imports = _imports(REPO_ROOT / "src" / "subio_v2" / "core" / "rule_model.py")

    assert "subio_v2.core.rule_model" not in nodes_imports
    assert "subio_v2.core.nodes" not in rules_imports


def test_rules_package_does_not_depend_on_workflow_or_node_models():
    violations = {
        str(path.relative_to(REPO_ROOT)): sorted(
            module
            for module in _imports(path)
            if module == "subio_v2.workflow"
            or module.startswith("subio_v2.workflow.")
            or module == "subio_v2.core.nodes"
        )
        for path in RULES_FILES
    }
    violations = {path: modules for path, modules in violations.items() if modules}

    assert violations == {}


def test_workflow_services_depend_on_registry_interfaces_not_concrete_adapters():
    workflow_dir = REPO_ROOT / "src" / "subio_v2" / "workflow"
    engine_imports = _imports(workflow_dir / "engine.py")
    provider_imports = _imports(workflow_dir / "providers.py")
    artifact_imports = _imports(workflow_dir / "artifacts.py")

    concrete_prefixes = (
        "subio_v2.adapters.clash_family.parser",
        "subio_v2.adapters.clash_family.parser",
        "subio_v2.adapters.subio.parser",
        "subio_v2.adapters.surge.parser",
        "subio_v2.adapters.links.parser",
        "subio_v2.adapters.clash_family.emitter",
        "subio_v2.adapters.clash_family.emitter",
        "subio_v2.adapters.surge.emitter",
        "subio_v2.adapters.links.dae",
        "subio_v2.adapters.links.v2rayn",
        "subio_v2.adapters.surge",
        "subio_v2.adapters.links.codecs",
    )

    assert not {
        module
        for module in engine_imports
        if module.startswith(
            ("subio_v2.parser", "subio_v2.emitter", "subio_v2.processor")
        )
        or module.startswith(concrete_prefixes)
    }
    assert not {
        module for module in provider_imports if module.startswith(concrete_prefixes)
    }
    assert not {
        module for module in artifact_imports if module.startswith(concrete_prefixes)
    }
    assert "subio_v2.adapters.catalog" in provider_imports
    assert "subio_v2.adapters.catalog" in artifact_imports
