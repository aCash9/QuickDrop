# QuickDrop documentation

| Task | Start with | Follow when relevant |
| --- | --- | --- |
| Android share sheet or send UI | [Product](product.md#sharing-flows) | [Architecture](architecture.md#native-apps) for the Android boundary, [protocol](../protocol/CONTEXT.md) for wire behavior |
| macOS receiving UI or menu bar | [Product](product.md#interface) | [Architecture](architecture.md#native-apps) for receiver lifecycle |
| Pairing or transfer contract changes | [Protocol](../protocol/CONTEXT.md) | [Architecture](architecture.md#local-connectivity) for transport, [product](product.md#pairing-and-receiving) for consent |
| Hotspot, discovery, or reconnect investigation | [Architecture](architecture.md#local-connectivity) | [Protocol](../protocol/CONTEXT.md#discovery-and-trust) for peer verification, [status](status.md#verification) for device evidence |
| Prototype handoff or test planning | [Status](status.md) | Load the product or protocol section that defines the behavior under test |

## Documentation maintenance

1. Find the owner of the topic through this index. Search that area before creating a document. Update the owner and link to it from other pages.
2. Use descriptive lowercase filenames with hyphens, descriptive headings, and relative links. Link dependencies where a reader needs them. Split a page when it has independently useful topics. Add a domain index when several modules need their own routing.
3. Treat product and architecture pages as plans until verified against implementation. Keep the cross-platform contract under [protocol](../protocol/CONTEXT.md). Record current implementation, open work, and dated verification results in [status](status.md).
4. For consequential design changes, preserve the decision, rationale, and evidence in the owning domain. Introduce a dedicated decision record when the history needs its own page. Mark superseded material and link its replacement.
5. After a change, update affected owners and status when applicable. Refresh links and index entries when you move or archive content. Check links from both inside and outside the docs directory.
