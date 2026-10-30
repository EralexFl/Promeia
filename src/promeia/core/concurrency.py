from __future__ import annotations
import os
from promeia.ui.loader import Loader
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, TypeVar

InputT = TypeVar("InputT")
OutputT = TypeVar("OutputT")

MIN_THREADS = 1

def run_parallel(items: list[InputT], worker: Callable[[InputT], OutputT], thread: int, verbose: bool = False, task_name: str = "Tasks") -> list[OutputT]:
    """Run tasks in parallel.

    Args:
        items: List of items to process.
        worker: Worker function.
        thread: Number of worker threads.
        verbose: Enable verbose output.
    """
    # If there are no items, return an empty list
    if not items:
        return []

    # Set threads if none is provided
    if thread is None:
        thread = MIN_THREADS
    
    # Set minimum and maximum threads
    max_threads = os.cpu_count() or MIN_THREADS
    # 2. Set minimum threads if thread is less than minimum threads
    # 3. Set maximum threads if thread is greater than maximum threads
    thread = min(max(thread, MIN_THREADS), max_threads)

    items_len = len(items)
    current_iteration = 0
    loader = None
    results = []

    if verbose:
        loader = Loader(title=task_name)
        loader.start()
    
    with ThreadPoolExecutor(max_workers=thread) as executor:
        futures = {executor.submit(worker, item): item for item in items}
        for future in as_completed(futures):
            current_iteration += 1
            try:
                result = future.result()
                results.append(result)
                if loader:
                    loader.update(f'{task_name} {current_iteration}/{items_len} completed.')
            except Exception as exc:
                if loader:
                    loader.warn(f'Generated an exception: {exc}')
        
    if loader:
        loader.ok(f'Finished {task_name} {current_iteration}/{items_len}.')

    return results