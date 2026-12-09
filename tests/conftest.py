import pytest

# Pure internal-structure invariants stay unmarked; all behavioral, adapter,
# format, CLI, HTTP, and security test modules carry the `contract` marker.
_INTERNAL_TEST_MODULES = frozenset(
    {
        "test_subio_v2_protocol_registry.py",
        "test_subio_v2_protocol_field_specs.py",
    }
)


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "contract: externally observable or adapter-level compatibility contract",
    )


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    for item in items:
        if item.path.name not in _INTERNAL_TEST_MODULES:
            item.add_marker(pytest.mark.contract)
