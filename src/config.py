"""Configuration and path management helpers."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict
import yaml


def get_project_root() -> Path:
    """Return the absolute path to the project root directory."""
    return Path(__file__).resolve().parent.parent


def load_yaml(path: str | Path) -> Dict[str, Any]:
    """Load a YAML configuration file safely."""
    p = Path(path)
    if not p.is_absolute():
        p = get_project_root() / p
    if not p.exists():
        raise FileNotFoundError(f"Configuration file not found: {p}")
    with open(p, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def load_experiment_config(config_path: str = "configs/experiment.yaml") -> Dict[str, Any]:
    """Load the master experiment configuration."""
    return load_yaml(config_path)


def load_models_config(config_path: str = "configs/models.yaml") -> Dict[str, Any]:
    """Load the models and providers configuration."""
    return load_yaml(config_path)
