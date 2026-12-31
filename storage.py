import io
from pathlib import Path
from minio import Minio

class ObjectStore:
    def __init__(self, config):
        self.root = Path(config["STORAGE_PATH"]).resolve()
        self.bucket = config["MINIO_BUCKET"]
        self.minio = None
        if config["STORAGE_MODE"] == "minio":
            if not config["MINIO_USER"] or not config["MINIO_PASSWORD"]:
                raise RuntimeError("Set MINIO_USER and MINIO_PASSWORD.")
            self.minio = Minio(config["MINIO_ENDPOINT"].replace("http://", "").replace("https://", ""), access_key=config["MINIO_USER"], secret_key=config["MINIO_PASSWORD"], secure=config["MINIO_SECURE"])
            if not self.minio.bucket_exists(self.bucket):
                self.minio.make_bucket(self.bucket)
        elif config["STORAGE_MODE"] == "local":
            self.root.mkdir(parents=True, exist_ok=True)
        else:
            raise ValueError("STORAGE_MODE must be minio or local")
    def path(self, key):
        p = (self.root / key).resolve()
        if self.root not in p.parents:
            raise ValueError("Invalid object key")
        return p
    def put(self, key, data):
        if self.minio:
            self.minio.put_object(self.bucket, key, io.BytesIO(data), len(data), content_type="application/octet-stream")
        else:
            p = self.path(key)
            p.parent.mkdir(parents=True, exist_ok=True)
            with p.open("xb") as f:
                f.write(data)
    def get(self, key):
        if self.minio:
            response = self.minio.get_object(self.bucket, key)
            try:
                return response.read()
            finally:
                response.close()
                response.release_conn()
        return self.path(key).read_bytes()
    def delete(self, key):
        if self.minio:
            self.minio.remove_object(self.bucket, key)
        else:
            self.path(key).unlink(missing_ok=True)
