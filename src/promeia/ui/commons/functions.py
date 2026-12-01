from __future__ import annotations
from datetime import date,datetime

def days_to_string(days: int) -> str:
    """Format days into a human-readable string."""
    if days is None or days < 0:
        return f"0 days"

    years = days // 365
    rem = days % 365

    months = rem // 30
    rem = rem % 30

    weeks = rem // 7
    days = rem % 7

    parts = []
    if years > 0:
        parts.append(f"{years} {'year' if years == 1 else 'years'}")
    if months > 0:
        parts.append(f"{months} {'month' if months == 1 else 'months'}")
    if weeks > 0 and years == 0:
        parts.append(f"{weeks} {'week' if weeks == 1 else 'weeks'}")
    if days > 0 and years == 0 and months == 0:
        parts.append(f"{days} {'day' if days == 1 else 'days'}")
  
    return " ".join(parts) if parts else f"{days} days"

def format_date(date_obj: str|date| datetime | None) -> str:
    if not date_obj:
        return "N/A"
    
    if isinstance(date_obj, str):
        try:
            parsed = datetime.fromisoformat(date_obj.replace("Z", "+00:00"))
            return parsed.strftime("%m/%d/%Y") 
        except ValueError:
            return date_obj
        
    if isinstance(date_obj, (date, datetime)): 
        return date_obj.strftime("%m/%d/%Y")
    
    return "N/A"

    