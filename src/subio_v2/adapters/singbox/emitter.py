import json
from typing import Any

from subio_v2.adapters.base import BaseEmitter
from subio_v2.core.errors import TemplateRenderError
from subio_v2.core.nodes import Node
from subio_v2.core.results import EmissionResult, IssueSeverity


def serialize_nodes(content: dict[str, Any], template: bool) -> str:
    return json.dumps(content, ensure_ascii=False, indent=2) + "\n"


def template_fragment(rendered: str, key: str) -> str:
    return json.dumps(json.loads(rendered)[key], ensure_ascii=False)


def validate_template(content: str, path: str) -> None:
    try:
        document = json.loads(content)
    except json.JSONDecodeError as exc:
        raise TemplateRenderError(f"Rendered sing-box template '{path}' is not valid JSON") from exc
    if not isinstance(document, dict):
        raise TemplateRenderError(f"Rendered sing-box template '{path}' must be a JSON object")


class SingBoxEmitter(BaseEmitter):
    platform = "sing-box"

    def emit_result(self, nodes: list[Node]) -> EmissionResult[dict[str, Any]]:
        issues = []
        sections: dict[str | None, list[tuple[int, Node]]] = {"outbounds": [], "endpoints": [], None: []}
        for index, node in enumerate(nodes):
            binding = self._conversion.target.codecs.get(node.type)
            sections[binding.section if binding else None].append((index, node))

        outbounds: list[dict[str, Any]] = []
        endpoints: list[dict[str, Any]] = []
        accepted_indices: set[int] = set()
        emitted_tags: set[str] = set()
        outbound_tags: set[str] = set()

        for section_name, target_list in (("outbounds", outbounds), ("endpoints", endpoints)):
            for index, node in sections[section_name]:
                encoded = self.encode_node(node)
                issues.extend(encoded.issues)
                if encoded.supported_node is None or encoded.content is None:
                    continue
                tag = encoded.content["tag"]
                if tag in emitted_tags:
                    issues.append(self.issue_for_node(
                        node, IssueSeverity.ERROR, f"Duplicate sing-box tag '{node.name}'",
                        field="name", code="conversion.duplicate-node-name",
                    ))
                    continue
                if section_name == "endpoints":
                    detour = encoded.content.get("detour")
                    if detour is not None and detour not in outbound_tags:
                        issues.append(self.issue_for_node(
                            node, IssueSeverity.ERROR,
                            f"Endpoint detour '{detour}' does not reference an emitted outbound tag",
                            field="dialer_proxy", code="conversion.invalid-endpoint-detour",
                        ))
                        continue
                else:
                    outbound_tags.add(tag)
                target_list.append(encoded.content)
                emitted_tags.add(tag)
                accepted_indices.add(index)

        for _, node in sections[None]:
            issues.extend(self.encode_node(node).issues)

        candidates = [node for i, node in enumerate(nodes) if i in accepted_indices]
        retained, relation_issues = self.retain_dialer_indices(nodes, candidates)
        issues.extend(relation_issues)
        supported_nodes = [node for i, node in enumerate(candidates) if i in retained]
        final_tags = {node.name for node in supported_nodes}
        return EmissionResult(
            content={
                "outbounds": [item for item in outbounds if item["tag"] in final_tags],
                "endpoints": [item for item in endpoints if item["tag"] in final_tags],
            },
            supported_nodes=supported_nodes,
            issues=issues,
        )
