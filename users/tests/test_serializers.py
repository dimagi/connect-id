import pytest

from delivery.channels import DeliveryChannel
from users.serializers import PhoneOtpRequestSerializer


class TestPhoneOtpRequestSerializer:
    @pytest.mark.parametrize("data", [{}, {"channel": None}, {"channel": ""}, {"channel": "sms"}])
    def test_channel_defaults_to_sms(self, data):
        serializer = PhoneOtpRequestSerializer(data=data)

        assert serializer.is_valid()
        assert serializer.validated_data == {"channel": DeliveryChannel.SMS}

    def test_whatsapp(self):
        serializer = PhoneOtpRequestSerializer(data={"channel": "whatsapp"})

        assert serializer.is_valid()
        assert serializer.validated_data == {"channel": DeliveryChannel.WHATSAPP}

    @pytest.mark.parametrize("data", [{"channel": "email"}, {"channel": "SMS"}, {"channel": 0}, {"channel": []}])
    def test_unknown_channel_is_invalid(self, data):
        assert not PhoneOtpRequestSerializer(data=data).is_valid()

    @pytest.mark.parametrize("data", [[], ["whatsapp"], "whatsapp", 1])
    def test_body_that_is_not_an_object_is_invalid(self, data):
        assert not PhoneOtpRequestSerializer(data=data).is_valid()
