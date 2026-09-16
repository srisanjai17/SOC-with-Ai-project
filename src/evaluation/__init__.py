"""Evaluation & Reporting — model performance metrics, evaluation dashboards, and automated reports.

Provides:
1. Comprehensive model evaluation (precision, recall, F1, AUC, calibration)
2. Model comparison and ablation studies
3. Automated report generation with multiple formats
4. Performance tracking over time
"""

from .evaluator import ModelEvaluator
from .report_generator import AutomatedReportGenerator

__all__ = ["ModelEvaluator", "AutomatedReportGenerator"]
