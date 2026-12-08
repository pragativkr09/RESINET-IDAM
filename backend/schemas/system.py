from typing import Any, Dict, List
from pydantic import BaseModel


class HealthResponse(BaseModel):
    status: str
    app_name: str
    environment: str
    database: Dict[str, Any]
    loaded_models: Dict[str, bool]
    datasets_available: Dict[str, bool]


class AboutResponse(BaseModel):
    project_title: str
    acronym_meaning: Dict[str, str]
    overview: str
    problem_statement: str
    objectives: List[str]
    proposed_system: str
    architecture_layers: List[Dict[str, str]]
    technology_stack: Dict[str, List[str]]
    methodology: List[Dict[str, str]]
    roles_of_pillars: Dict[str, str]
    dataset_scope_and_limitations: List[str]
