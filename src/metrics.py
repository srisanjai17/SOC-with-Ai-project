"""Accuracy metrics. Works for classification AND regression."""
import math

def accuracy(pred, true):
    if len(pred) != len(true):
        raise ValueError("length mismatch")
    if not pred:
        raise ValueError("empty input")
    return sum(p == t for p, t in zip(pred, true)) / len(pred)

def precision_recall_f1(pred, true, positive=True):
    tp = sum(p == positive and t == positive for p, t in zip(pred, true))
    fp = sum(p == positive and t != positive for p, t in zip(pred, true))
    fn = sum(p != positive and t == positive for p, t in zip(pred, true))
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec  = tp / (tp + fn) if tp + fn else 0.0
    f1   = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"precision": prec, "recall": rec, "f1": f1}

def mae(pred, true):
    return sum(abs(p - t) for p, t in zip(pred, true)) / len(pred)

def rmse(pred, true):
    return math.sqrt(sum((p - t) ** 2 for p, t in zip(pred, true)) / len(pred))
