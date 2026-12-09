from abc import ABC, abstractmethod

from cloudguard.models import CloudResource


class BaseCollector(ABC):
    """Common interface for cloud provider collectors."""

    @abstractmethod
    def collect(self) -> list[CloudResource]:
        """Collect cloud resources and return standardized resource objects."""
        raise NotImplementedError
