from cloudguard.models import CloudResource


def test_cloud_resource_creation():
    resource = CloudResource(
        id="bucket-001",
        provider="aws",
        resource_type="storage_bucket",
        name="test-bucket",
        region="af-south-1",
    )

    assert resource.provider == "aws"
    assert resource.name == "test-bucket"
    assert resource.properties == {}
    assert resource.tags == {}
