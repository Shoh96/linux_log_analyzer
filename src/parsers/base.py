from abc import ABC, abstractmethod
from typing import Dict, Any, Generator, Optional

class BaseParser(ABC):
    @abstractmethod
    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        """
        Parse a single line from a log file.
        Returns a dict of parsed fields or None if the line does not match.
        """
        pass
        
    def parse_file(self, filepath: str) -> Generator[Dict[str, Any], None, None]:
        """
        Reads a file line by line and yields dictionaries of parsed values.
        Handles file encoding and skips unparseable lines.
        """
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                stripped = line.strip()
                if not stripped:
                    continue
                parsed = self.parse_line(stripped)
                if parsed:
                    yield parsed
