# Scan Mania (Shaastra CTF) -- first half of the flag is the CameraOwnerName EXIF
# tag of window.png (actually a HEIC), Base64-encoded five times. The second half
# is handwritten in the photo named "flag"; this also converts it to JPEG to read.
# Needs: pip install pillow pillow-heif
import base64
from PIL import Image
import pillow_heif

pillow_heif.register_heif_opener()

exif = Image.open("dump/Pictures/window.png").getexif()
s = exif.get_ifd(0x8769)[42032]      # CameraOwnerName
print("owner:", s)
for i in range(1, 6):
    s = base64.b64decode(s).decode()
    print(i, s)

# second half is handwritten: convert it and open the image
Image.open("dump/Pictures/flag").convert("RGB").save("flag.jpg")
