"""
Compatibility shim for pickles that reference a top-level module named
"_loss" (e.g. older training environments that built a compiled extension
with that name). This module attempts to re-export symbols from
`sklearn._loss` so unpickling can find expected classes/functions.

If this shim does not satisfy unpickling (e.g. because a compiled Cython
extension is required), the proper fix is to reserialize the model in a
portable format or provide the original extension used during training.
"""
try:
    from sklearn._loss import *  # re-export public symbols
except Exception:
    try:
        import sklearn._loss as _skl_loss
        for _name, _obj in _skl_loss.__dict__.items():
            if not _name.startswith('__'):
                globals()[_name] = _obj
    except Exception:
        # If sklearn._loss is unavailable, leave shim minimal; import will
        # still succeed but specific attributes may be missing and cause
        # runtime errors during unpickling or use.
        pass

# Some pickles reference compiled Cython classes with names like
# `CyHalfBinomialLoss`. Create aliases to the pure-Python implementations
# provided by `sklearn._loss.loss` so unpickling can find the expected names.
try:
    from sklearn._loss import loss as _loss_mod
    # Common loss class names used by scikit-learn's _loss module
    _alias_map = {
        'CyHalfBinomialLoss': getattr(_loss_mod, 'HalfBinomialLoss', None),
        'CyHalfPoissonLoss': getattr(_loss_mod, 'HalfPoissonLoss', None),
        'CyHalfGammaLoss': getattr(_loss_mod, 'HalfGammaLoss', None),
        'CyHalfTweedieLoss': getattr(_loss_mod, 'HalfTweedieLoss', None),
        'CyHalfMultinomialLoss': getattr(_loss_mod, 'HalfMultinomialLoss', None),
        'CyPinballLoss': getattr(_loss_mod, 'PinballLoss', None),
        'CyHuberLoss': getattr(_loss_mod, 'HuberLoss', None),
    }
    for _cy_name, _py_cls in _alias_map.items():
        if _py_cls is not None and _cy_name not in globals():
            globals()[_cy_name] = _py_cls
except Exception:
    pass
