EMAIL_OTP_VERIFICATION = "email_otp_verification"
# On: reject integrity tokens not made for this request (wrong hash), too old, or already used. Off: only log them.
INTEGRITY_REQUEST_BINDING = "integrity_request_binding"
# On: the app may ask for OTPs by WhatsApp (the channel parameter of send_session_otp and validate_phone).
# Off: those requests get WHATSAPP_SEND_FAILED. The app reads it from /toggles/ to decide whether to offer WhatsApp.
WHATSAPP_OTP = "whatsapp_otp"
