import json
from pathlib import Path

import pytest

from cloudguard.loader import load_resources
from cloudguard.models import CloudResource

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "resources.json"


def test_loader_reads_resources_from_json():
    resources = load_resources(FIXTURE_PATH)

    assert len(resources) == 4

    assert all(isinstance(resource, CloudResource) for resource in resources)

    resource_ids = {resource.id for resource in resources}
    assert "bucket-003" in resource_ids


def test_loader_reads_resource_properties():
    resources = load_resources(FIXTURE_PATH)

    bucket = resources[0]

    assert bucket.id == "bucket-001"
    assert bucket.resource_type == "storage_bucket"
    assert bucket.properties["public_access"] is True
    assert bucket.properties["encryption"] is False


def test_loader_reads_public_acl_properties():
    resources = load_resources(FIXTURE_PATH)

    bucket = next(resource for resource in resources if resource.id == "bucket-003")

    assert bucket.properties["public_acl"] is True
    assert bucket.properties["public_acl_details"] == [
        {
            "grantee": "AllUsers",
            "permission": "READ",
        }
    ]

    assert bucket.properties["block_public_access"] == {
        "BlockPublicAcls": False,
        "IgnorePublicAcls": False,
        "BlockPublicPolicy": False,
        "RestrictPublicBuckets": False,
    }


def test_loader_handles_empty_resource_list(tmp_path):
    file_path = tmp_path / "empty.json"
    file_path.write_text("[]", encoding="utf-8")

    assert load_resources(file_path) == []


def test_loader_rejects_invalid_json(tmp_path):
    file_path = tmp_path / "invalid.json"
    file_path.write_text("{invalid json}", encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid JSON"):
        load_resources(file_path)


def test_loader_rejects_non_list_json_root(tmp_path):
    file_path = tmp_path / "object.json"
    file_path.write_text("{}", encoding="utf-8")

    with pytest.raises(ValueError, match="root must be a list"):
        load_resources(file_path)


def test_loader_rejects_non_dictionary_resource(tmp_path):
    file_path = tmp_path / "resource.json"
    file_path.write_text(
        json.dumps(["not-a-resource"]),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="must be a JSON object"):
        load_resources(file_path)


def test_loader_rejects_missing_required_field(tmp_path):
    resource = {
        "id": "bucket-001",
        "provider": "aws",
        "resource_type": "storage_bucket",
        "name": "test-bucket",
    }

    file_path = tmp_path / "missing-field.json"
    file_path.write_text(
        json.dumps([resource]),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="region"):
        load_resources(file_path)


def test_loader_rejects_invalid_properties(tmp_path):
    resource = {
        "id": "bucket-001",
        "provider": "aws",
        "resource_type": "storage_bucket",
        "name": "test-bucket",
        "region": "af-south-1",
        "properties": [],
    }

    file_path = tmp_path / "invalid-properties.json"
    file_path.write_text(
        json.dumps([resource]),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="properties"):
        load_resources(file_path)


def test_loader_rejects_invalid_tags(tmp_path):
    resource = {
        "id": "bucket-001",
        "provider": "aws",
        "resource_type": "storage_bucket",
        "name": "test-bucket",
        "region": "af-south-1",
        "tags": [],
    }

    file_path = tmp_path / "invalid-tags.json"
    file_path.write_text(
        json.dumps([resource]),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="tags"):
        load_resources(file_path)


def test_loader_rejects_non_string_tag_values(tmp_path):
    resource = {
        "id": "bucket-001",
        "provider": "aws",
        "resource_type": "storage_bucket",
        "name": "test-bucket",
        "region": "af-south-1",
        "tags": {
            "Environment": 123,
        },
    }

    file_path = tmp_path / "invalid-tag-values.json"
    file_path.write_text(
        json.dumps([resource]),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="tag keys and values"):
        load_resources(file_path)
