from importlib.metadata import version, PackageNotFoundError 
  
def _get_version() -> str: 
    try:
        return version("promeia") 
    except PackageNotFoundError:
        return "0.0.0"