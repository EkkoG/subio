from subio_v2.adapters.catalog import (
    all_formats,
    get_emitter,
    get_format,
    get_parser,
    normalize_format,
    resolve_format,
)


def test_platform_resolution_distinguishes_alias_and_deprecation():
    mihomo = resolve_format("mihomo")
    alias = resolve_format("clash-meta")
    clash = resolve_format("clash")

    assert mihomo is not None
    assert mihomo.canonical == "mihomo"
    assert not mihomo.alias
    assert not mihomo.deprecated

    assert alias is not None
    assert alias.canonical == "mihomo"
    assert alias.alias
    assert not alias.deprecated
    assert alias.replacement == "mihomo"

    assert clash is not None
    assert clash.canonical == "clash"
    assert not clash.alias
    assert clash.deprecated
    assert clash.replacement == "mihomo"


def test_normalize_format_preserves_unknown_names():
    assert normalize_format("mihomo") == "mihomo"
    assert normalize_format("clash-meta") == "mihomo"
    assert normalize_format("clash") == "clash"
    assert normalize_format("unknown") == "unknown"


def test_format_catalog_owns_names_aliases_and_directions():
    formats = {spec.name: spec for spec in all_formats()}
    assert set(formats) == {
        "mihomo",
        "clash",
        "stash",
        "surge",
        "dae",
        "v2rayn",
        "subio",
        "sing-box",
    }
    assert get_format("clash-meta") is formats["mihomo"]
    assert normalize_format("clash-meta") == "mihomo"
    assert formats["clash"].deprecated is True
    assert formats["clash"].replacement == "mihomo"
    assert formats["subio"].parser_factory is not None
    assert formats["subio"].emitter_factory is None
    assert formats["sing-box"].parser_factory is not None
    assert formats["sing-box"].emitter_factory is not None
    assert formats["dae"].parser_factory is None
    assert formats["dae"].emitter_factory is not None
    assert get_parser("dae") is None
    assert get_emitter("subio") is None
