import hashlib


def compute_hashes(file_field):
    """Compute SHA256 and MD5 for a Django FileField or file-like object.

    Returns dict: {"sha256": <hex>, "md5": <hex>}
    """
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()

    # file_field may be an UploadedFile or FileField; ensure at start
    file_field.seek(0)
    for chunk in file_field.chunks():
        sha256.update(chunk)
        md5.update(chunk)
    # reset pointer for later storage operations
    try:
        file_field.seek(0)
    except Exception:
        pass

    return {"sha256": sha256.hexdigest(), "md5": md5.hexdigest()}
