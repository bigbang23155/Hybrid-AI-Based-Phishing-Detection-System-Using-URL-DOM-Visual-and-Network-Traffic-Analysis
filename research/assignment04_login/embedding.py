"""Frozen MobileNetV2 global-average-pooled descriptors of the original top viewport."""

import io
import numpy as np
from PIL import Image, ImageOps


def session(weights):
    import onnxruntime as ort

    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 2
    opts.inter_op_num_threads = 1
    opts.log_severity_level = 3
    return ort.InferenceSession(
        str(weights), sess_options=opts, providers=["CPUExecutionProvider"]
    )


def arrange(b):
    src = ImageOps.exif_transpose(Image.open(io.BytesIO(b))).convert("RGB")
    w, h = src.size
    src = src.crop((0, 0, w, min(h, round(w * 1.15))))
    src.thumbnail((224, 224), Image.Resampling.LANCZOS)
    padded = Image.new("RGB", (224, 224), (127, 127, 127))
    padded.paste(src, ((224 - src.width) // 2, (224 - src.height) // 2))
    a = np.asarray(padded, dtype=np.float32) / 255
    return np.moveaxis(
        (a - np.array([0.485, 0.456, 0.406], dtype="f"))
        / np.array([0.229, 0.224, 0.225], dtype="f"),
        -1,
        0,
    )


def encode(s, batch):
    x = s.run(None, {"input": np.stack([arrange(b) for b in batch])})[0]
    return x / np.maximum(np.linalg.norm(x, axis=1, keepdims=True), 1e-8)


def prepare(original, output):
    import onnx

    orig = onnx.load(str(original))
    if orig.graph.node[-1].op_type != "Gemm":
        raise ValueError("unexpected ONNX graph")
    pooled = orig.graph.node[-1].input[0]
    del orig.graph.node[-1]
    del orig.graph.output[:]
    orig.graph.output.append(
        onnx.helper.make_tensor_value_info(
            pooled, onnx.TensorProto.FLOAT, ["batch_size", 1280]
        )
    )
    onnx.save(orig, str(output))
