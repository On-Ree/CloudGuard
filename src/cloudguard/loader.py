import json
from pathlib import Path
from typing import Any

from cloudguard.models import CloudResource

REQUIRED_FIELDS = (
    "id",
    "provider",
    "resource_type",
    "name",
    "region",
)


def _validate_resource(
    item: Any,
    index: int,
) -> CloudResource:
    """Validate one JSON resource and create its model."""

    if not isinstance(item, dict):
        raise ValueError(f"Resource at index {index} must be a JSON object.")

    for field in REQUIRED_FIELDS:
        value = item.get(field)

        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                f"Resource at index {index} has a missing or invalid '{field}' field."
            )

    properties = item.get("properties", {})
    tags = item.get("tags", {})

    if not isinstance(properties, dict):
        raise ValueError(f"Resource at index {index}: 'properties' must be an object.")

    if not isinstance(tags, dict):
        raise ValueError(f"Resource at index {index}: 'tags' must be an object.")

    if not all(
        isinstance(key, str) and isinstance(value, str) for key, value in tags.items()
    ):
        raise ValueError(
            f"Resource at index {index}: tag keys and values must be strings."
        )

    return CloudResource(
        id=item["id"],
        provider=item["provider"],
        resource_type=item["resource_type"],
        name=item["name"],
        region=item["region"],
        properties=properties,
        tags=tags,
    )


def load_resources(
    file_path: str | Path,
) -> list[CloudResource]:
    """Load and validate cloud resources from a JSON file."""

    path = Path(file_path)

    try:
        with path.open("r", encoding="utf-8") as file:
            data = json.load(file)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Invalid JSON in '{path}': {exc.msg} "
            f"at line {exc.lineno}, column {exc.colno}."
        ) from exc

    if not isinstance(data, list):
        raise ValueError("The JSON root must be a list of cloud resources.")

    return [_validate_resource(item, index) for index, item in enumerate(data)]
