from __future__ import annotations
import json
from promeia.models.database import Dependency,Project
from promeia.models.packages import DependencyType,ScorePenalty
from promeia.ui.loader import Loader

SEVERITY_DEDUCTIONS: dict[str, int] = {
    "CRITICAL": 50,
    "HIGH": 25,
    "MEDIUM": 10,
    "MODERATE": 10,
    "LOW": 5,
}

OUTDATED_THRESHOLDS = [
    (1095, "CRITICAL", 30), # 3 years
    (365, "HIGH", 20),      # 1 year
    (180, "MEDIUM", 10),    # 6 months  
    (60, "LOW", 5),         # 2 months
] 

STALENESS_THRESHOLDS = (
    (1095, "ABANDONED", 15, "Package appears abandoned (no release in over 3 years)"),
    (730, "STALE", 5, "Package has low maintenance activity (no release in over 2 years)"),
)

def decay_score(dependency: Dependency,deduction:int, is_dev:bool = False) -> int:
    if is_dev:
        deduction = int(deduction * 0.5)
    dependency.security_score -= deduction
    dependency.security_score = max(0, dependency.security_score)

    return deduction
    

def calculate_score_dependency(dependency: Dependency,save: bool = False,verbose:bool = False) -> int:
    """
    Calculate the security score of a dependency.
    score = 100 - penalties (vulnerabilities, outdated, deprecated)
    """
    
    is_dev = dependency.dep_type in (DependencyType.DEV, DependencyType.PEER, DependencyType.OPTIONAL)
    dependency.security_score = 100
    penalties: list[ScorePenalty] = []

    loader = None
    if verbose:
        loader = Loader(title=f"Calculating score for {dependency.name}: {dependency.security_score}")
        loader.start()

    if dependency.version_spec == "*" or dependency.version_spec == "latest":
        deduction = 10
        effective_deduction = decay_score(dependency,deduction, is_dev)
        penalties.append(ScorePenalty("wildcard", effective_deduction, "Dependency uses wildcard version specifier"))

    # Deprecated
    if dependency.is_deprecated:
        deduction = 25
        effective_deduction = decay_score(dependency,deduction, is_dev)
        penalties.append(ScorePenalty("deprecated", effective_deduction, "Dependency is deprecated"))

    # Outdated
    if dependency.is_outdated:
        if dependency.lag_days and dependency.lag_days > 0:
            for days, level, deduction in OUTDATED_THRESHOLDS:
                if dependency.lag_days > days:
                    effective_deduction = decay_score(dependency,deduction, is_dev)
                    penalties.append(ScorePenalty(f"outdated: {level}", effective_deduction, f"Dependency is outdated: {dependency.version_spec} -> {dependency.latest_version}"))
                    break

    # Abandoned
    Abandoned_days = dependency.last_release_days or 0
    if Abandoned_days:
        for days, level, deduction, reason in STALENESS_THRESHOLDS:
            if Abandoned_days > days:
                effective_deduction = decay_score(dependency,deduction, is_dev)
                penalties.append(ScorePenalty(f"STALE", effective_deduction, reason))
                dependency.stale = level
                break

    # Vulnerabilities 
    if dependency.has_vulnerabilities:
        for vulnerability in dependency.vulnerabilities:
            severity = (vulnerability.severity or "UNKNOWN").upper()
            deduction = SEVERITY_DEDUCTIONS.get(severity, 10)
            effective_deduction = decay_score(dependency,deduction, is_dev)
            penalties.append(ScorePenalty(f"vulnerability: {severity}", effective_deduction, f"Security vulnerability: {vulnerability.osv_id} ({severity})"))

    dependency.score_breakdown = json.dumps([p.__dict__ for p in penalties])
    if save:
        dependency.save()

    if loader:
        loader.stop()

    return max(0, dependency.security_score)
    
def calculate_project_score(project:Project,dependencies:list[Dependency] | None = None,save:bool=False,verbose:bool = False)->int:
    project.score = 100
    sum_scores = 0
    
    if dependencies is None:
        dependencies = list(project.dependencies)
    
    for dependency in dependencies:
        sum_scores += calculate_score_dependency(dependency,save,verbose)
    
    if dependencies:
        project.score = round(sum_scores / len(dependencies))
    
    if save:
        project.save()
    return project.score

