import base64
from io import BytesIO

import pyotp
import qrcode
from qrcode.image.svg import SvgPathFillImage


def provisioning(secret, username):
    # QR generation is local. The authenticator seed never goes to an image service.
    uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="Keyhaven")
    picture = qrcode.make(uri, image_factory=SvgPathFillImage, box_size=5, border=4)
    stream = BytesIO()
    picture.save(stream)
    return "data:image/svg+xml;base64," + base64.b64encode(stream.getvalue()).decode()
