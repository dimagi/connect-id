from abc import ABC, abstractmethod
from dataclasses import dataclass

from phonenumber_field.phonenumber import PhoneNumber

from delivery.base import SendError, SendResult


@dataclass(frozen=True)
class SmsMessage:
    to: PhoneNumber
    body: str


class BaseSmsVendor(ABC):
    name: str

    def send(self, message: SmsMessage) -> SendResult:
        try:
            return self._send(message, self.get_sender(message))
        except SendError:
            raise
        except Exception as e:
            raise SendError(self.name, str(e), self.error_code(e)) from e

    def get_sender(self, message: SmsMessage) -> str | None:
        """Sender ID to send from. None means the vendor picks its own."""
        return None

    def error_code(self, exc: Exception) -> str | None:
        """The vendor's own code for a failure. None if it does not have one."""
        return None

    @abstractmethod
    def _send(self, message: SmsMessage, sender: str | None) -> SendResult:
        """Call the vendor's API. Raise anything; send() converts it."""
