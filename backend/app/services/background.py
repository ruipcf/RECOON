"""
Background Task Executor for FastAPI Backend.
Executes long-running tools (nmap scans, etc.) in background threads
and provides WebSocket notifications.
"""

import asyncio
import threading
import queue
import time
from typing import Any, Callable, Dict, List, Optional
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from loguru import logger


class TaskPriority(Enum):
    LOW = 1
    NORMAL = 2
    HIGH = 3


class TaskType(Enum):
    NMAP_SCAN = "nmap_scan"
    VULNERABILITY_SCAN = "vulnerability_scan"
    SERVICE_ENUM = "service_enumeration"
    CUSTOM_COMMAND = "custom_command"
    CVE_EXPLOIT = "cve_exploit"
    MSF_CHECK = "msf_check"
    GENERIC = "generic"


@dataclass
class TaskNotification:
    task_id: str
    task_name: str
    task_type: TaskType
    status: str
    summary: str
    result: Any = None
    error: Optional[str] = None
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    seen: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "task_name": self.task_name,
            "task_type": self.task_type.value,
            "status": self.status,
            "summary": self.summary,
            "result": self.result,
            "error": self.error,
            "timestamp": self.timestamp,
            "seen": self.seen
        }


@dataclass
class BackgroundTask:
    task_id: str
    task_name: str
    task_type: TaskType
    tool_func: Callable
    args: Dict[str, Any]
    priority: TaskPriority = TaskPriority.NORMAL
    callback: Optional[Callable[[Any], None]] = None

    status: str = "pending"
    result: Any = None
    error: Optional[str] = None
    progress: int = 0
    progress_message: str = ""

    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    started_at: Optional[str] = None
    completed_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "task_name": self.task_name,
            "task_type": self.task_type.value,
            "status": self.status,
            "progress": self.progress,
            "progress_message": self.progress_message,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "error": self.error,
            "has_result": self.result is not None
        }


class BackgroundExecutor:
    def __init__(self, max_workers: int = 4):
        self.max_workers = max_workers
        self._tasks: Dict[str, BackgroundTask] = {}
        self._notifications: List[TaskNotification] = []
        self._task_counter = 0
        self._lock = threading.Lock()
        self._notification_lock = threading.Lock()
        self._notification_callbacks: List[Callable[[TaskNotification], None]] = []
        self._worker_queue: queue.PriorityQueue = queue.PriorityQueue()
        self._workers: List[threading.Thread] = []
        self._shutdown = False
        logger.info(f"BackgroundExecutor initialized with {max_workers} workers")

    def start(self):
        for i in range(self.max_workers):
            worker = threading.Thread(
                target=self._worker_loop,
                name=f"BackgroundWorker-{i}",
                daemon=True
            )
            worker.start()
            self._workers.append(worker)
        logger.info(f"Started {self.max_workers} background workers")

    def _worker_loop(self):
        while not self._shutdown:
            try:
                priority, task_id = self._worker_queue.get(timeout=1.0)
                with self._lock:
                    task = self._tasks.get(task_id)
                if task and task.status == "pending":
                    self._execute_task(task)
                self._worker_queue.task_done()
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"Worker error: {e}")

    def _execute_task(self, task: BackgroundTask):
        task.status = "running"
        task.started_at = datetime.now().isoformat()
        task.progress = 10
        task.progress_message = "Starting..."
        logger.info(f"Executing task: {task.task_id} - {task.task_name}")

        try:
            task.progress = 30
            task.progress_message = "Executing..."
            result = task.tool_func(task.args)
            task.progress = 90
            task.progress_message = "Processing results..."
            task.result = result
            task.status = "completed"
            task.progress = 100
            task.progress_message = "Done"
            task.completed_at = datetime.now().isoformat()
            logger.info(f"Task completed: {task.task_id}")

            summary = self._generate_summary(task)
            notification = TaskNotification(
                task_id=task.task_id,
                task_name=task.task_name,
                task_type=task.task_type,
                status="completed",
                summary=summary,
                result=result
            )
            self._add_notification(notification)

            if task.callback:
                try:
                    task.callback(result)
                except Exception as cb_err:
                    logger.error(f"Callback error: {cb_err}")

        except Exception as e:
            task.error = str(e)
            task.status = "failed"
            task.progress = 100
            task.progress_message = f"Failed: {str(e)}"
            task.completed_at = datetime.now().isoformat()
            logger.error(f"Task failed: {task.task_id} - {e}")

            notification = TaskNotification(
                task_id=task.task_id,
                task_name=task.task_name,
                task_type=task.task_type,
                status="failed",
                summary=f"Task failed: {str(e)}",
                error=str(e)
            )
            self._add_notification(notification)

    def _generate_summary(self, task: BackgroundTask) -> str:
        if task.task_type == TaskType.NMAP_SCAN:
            return self._summarize_nmap_result(task.result)
        elif task.task_type == TaskType.VULNERABILITY_SCAN:
            return self._summarize_vuln_result(task.result)
        elif task.task_type == TaskType.CVE_EXPLOIT:
            return self._summarize_exploit_result(task.result)
        elif task.task_type == TaskType.MSF_CHECK:
            return self._summarize_msf_check_result(task.result)
        else:
            return f"Task '{task.task_name}' completed successfully"

    def _summarize_nmap_result(self, result: Any) -> str:
        if isinstance(result, str):
            open_count = result.lower().count("open")
            if "host is up" in result.lower():
                return f"Scan complete: Host is up, {open_count} open port(s) found"
            elif "host seems down" in result.lower():
                return "Scan complete: Host appears to be down"
            else:
                return f"Scan complete: {open_count} open port(s) found"
        return "Nmap scan completed"

    def _summarize_vuln_result(self, result: Any) -> str:
        if isinstance(result, str):
            vuln_keywords = ["vulnerable", "cve-", "exploit"]
            vuln_count = sum(1 for kw in vuln_keywords if kw in result.lower())
            if vuln_count > 0:
                return "Vulnerability scan complete: Potential issues found"
            return "Vulnerability scan complete: No obvious vulnerabilities"
        return "Vulnerability scan completed"

    def _summarize_msf_check_result(self, result: Any) -> str:
        if isinstance(result, dict):
            total = len(result)
            exploitable = sum(1 for v in result.values() if v is not None)
            return f"MSF check: {exploitable}/{total} CVEs have exploit modules"
        return "Metasploit module check completed"

    def _summarize_exploit_result(self, result: Any) -> str:
        if isinstance(result, dict):
            status = result.get("status", "")
            session_name = result.get("session_name")
            target = result.get("target", "")
            if session_name:
                return f"Exploit successful: Meterpreter session opened on {target}"
            elif status == "no_module":
                return "No Metasploit module found for this CVE"
            elif status == "no_session":
                return f"Module does not open sessions (auxiliary/dos or scanner): {result.get('output','')[:120]}"
            elif status == "failed":
                return "Exploit failed: No session was created"
            elif status == "timeout":
                return "Exploit timed out waiting for session"
            else:
                return f"Exploit completed (status: {status})"
        # fallback for string results (old format)
        if isinstance(result, str):
            result_lower = result.lower()
            if "session" in result_lower and "opened" in result_lower:
                return "Exploit successful: Session established"
            elif "vulnerable" in result_lower:
                return "Target appears vulnerable"
            elif "not vulnerable" in result_lower:
                return "Target not vulnerable to this exploit"
            elif "no module" in result_lower or "not found" in result_lower:
                return "No exploit module found for this CVE"
            elif "error" in result_lower:
                return "Exploit attempt encountered errors"
            else:
                return "Exploit attempt completed"
        return "Exploit attempt completed"

    def _add_notification(self, notification: TaskNotification):
        with self._notification_lock:
            self._notifications.append(notification)
        for callback in self._notification_callbacks:
            try:
                callback(notification)
            except Exception as e:
                logger.error(f"Notification callback error: {e}")

    def register_notification_callback(self, callback: Callable[[TaskNotification], None]):
        self._notification_callbacks.append(callback)

    def submit_task(
        self,
        task_name: str,
        tool_func: Callable,
        args: Dict[str, Any],
        task_type: TaskType = TaskType.GENERIC,
        priority: TaskPriority = TaskPriority.NORMAL,
        callback: Optional[Callable[[Any], None]] = None
    ) -> str:
        with self._lock:
            self._task_counter += 1
            task_id = f"bg_task_{self._task_counter}_{int(time.time())}"

        task = BackgroundTask(
            task_id=task_id,
            task_name=task_name,
            task_type=task_type,
            tool_func=tool_func,
            args=args,
            priority=priority,
            callback=callback
        )

        with self._lock:
            self._tasks[task_id] = task

        self._worker_queue.put((-priority.value, task_id))
        logger.info(f"Task submitted: {task_id} - {task_name}")
        return task_id

    def get_task(self, task_id: str) -> Optional[BackgroundTask]:
        with self._lock:
            return self._tasks.get(task_id)

    def get_task_status(self, task_id: str) -> Optional[Dict[str, Any]]:
        task = self.get_task(task_id)
        return task.to_dict() if task else None

    def get_all_tasks(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [task.to_dict() for task in self._tasks.values()]

    def get_running_tasks(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [task.to_dict() for task in self._tasks.values() if task.status == "running"]

    def get_pending_tasks(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [task.to_dict() for task in self._tasks.values() if task.status == "pending"]

    def get_notifications(self, unseen_only: bool = False) -> List[Dict[str, Any]]:
        with self._notification_lock:
            if unseen_only:
                return [n.to_dict() for n in self._notifications if not n.seen]
            return [n.to_dict() for n in self._notifications]

    def get_unseen_notification_count(self) -> int:
        with self._notification_lock:
            return sum(1 for n in self._notifications if not n.seen)

    def mark_notification_seen(self, task_id: str):
        with self._notification_lock:
            for notification in self._notifications:
                if notification.task_id == task_id:
                    notification.seen = True
                    break

    def mark_all_notifications_seen(self):
        with self._notification_lock:
            for notification in self._notifications:
                notification.seen = True

    def cancel_task(self, task_id: str) -> bool:
        with self._lock:
            task = self._tasks.get(task_id)
            if task and task.status == "pending":
                task.status = "cancelled"
                task.completed_at = datetime.now().isoformat()
                logger.info(f"Task cancelled: {task_id}")
                return True
        return False

    def cleanup_completed_tasks(self, max_age_seconds: int = 3600):
        cutoff = datetime.now().timestamp() - max_age_seconds
        with self._lock:
            to_remove = [
                task_id for task_id, task in self._tasks.items()
                if task.status in ["completed", "failed", "cancelled"]
                and task.completed_at
                and datetime.fromisoformat(task.completed_at).timestamp() < cutoff
            ]
            for task_id in to_remove:
                del self._tasks[task_id]
            if to_remove:
                logger.info(f"Cleaned up {len(to_remove)} old tasks")

    def shutdown(self):
        logger.info("Shutting down BackgroundExecutor")
        self._shutdown = True
        for worker in self._workers:
            worker.join(timeout=2.0)


def _run_async_in_thread(coro):
    """Run async coroutine in a new event loop (safe for background threads)."""
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        return loop.run_until_complete(coro)
    finally:
        try:
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        except Exception:
            pass
        finally:
            loop.close()


def create_nmap_task(
    executor: BackgroundExecutor,
    target: str,
    scan_type: str = "quick",
    callback=None
) -> str:
    from app.services.mcp_client import run_nmap_scan

    def run_nmap(args):
        result = _run_async_in_thread(run_nmap_scan(args["target"], args.get("scan_type", "quick")))
        if result.get("status") == "error":
            raise RuntimeError(f"Nmap failed: {result.get('error', 'Unknown error')}")
        return result.get("output", "")

    scan_names = {
        "quick": "Quick Scan", "full": "Full Port Scan", "stealth": "Stealth Scan",
        "version": "Version Detection", "os_detection": "OS Detection",
        "aggressive": "Aggressive Scan", "vulnerability": "Vulnerability Scan"
    }
    return executor.submit_task(
        task_name=f"{scan_names.get(scan_type, scan_type.title())}: {target}",
        tool_func=run_nmap,
        args={"target": target, "scan_type": scan_type},
        task_type=TaskType.NMAP_SCAN,
        priority=TaskPriority.NORMAL,
        callback=callback
    )


def create_arp_scan_task(
    executor: BackgroundExecutor,
    interface: str = "",
    subnet: str = "",
    callback=None,
) -> str:
    from app.services.mcp_client import run_arp_scan

    def run_arp(args):
        result = _run_async_in_thread(
            run_arp_scan(args.get("interface", ""), args.get("subnet", ""))
        )
        if result.get("status") == "error":
            raise RuntimeError(f"Scan failed: {result.get('error', 'Unknown error')}")
        return result

    task_name = f"LAN Discovery: {subnet}" if subnet else "ARP Scan - Local Network"
    return executor.submit_task(
        task_name=task_name,
        tool_func=run_arp,
        args={"interface": interface, "subnet": subnet},
        task_type=TaskType.NMAP_SCAN,
        priority=TaskPriority.NORMAL,
        callback=callback
    )


def create_vulnerability_scan_task(executor: BackgroundExecutor, target: str, callback=None) -> str:
    from app.services.mcp_client import run_nmap_scan

    def run_vuln(args):
        result = _run_async_in_thread(run_nmap_scan(args["target"], "vulnerability"))
        if result.get("status") == "error":
            raise RuntimeError(f"Vulnerability scan failed: {result.get('error', 'Unknown error')}")
        return result.get("output", "")

    return executor.submit_task(
        task_name=f"Vulnerability Scan: {target}",
        tool_func=run_vuln,
        args={"target": target},
        task_type=TaskType.VULNERABILITY_SCAN,
        priority=TaskPriority.NORMAL,
        callback=callback
    )


def create_cve_exploit_task(
    executor: BackgroundExecutor,
    cve_id: str,
    target_ip: str,
    target_port: int,
    cvss_score: float = 0.0,
    module=None,
    callback=None
) -> str:
    from app.services.metasploit_client import run_metasploit_interactive

    def run_exploit(args):
        result = _run_async_in_thread(
            run_metasploit_interactive(args["cve_id"], args["target_ip"], args["target_port"], args.get("module"))
        )
        if result.get("status") in ("error", "no_module"):
            raise RuntimeError(f"Exploit failed: {result.get('output', 'Unknown error')}")
        return result  # return the full dict, not just output string

    return executor.submit_task(
        task_name=f"CVE Exploit: {cve_id} on {target_ip}:{target_port}",
        tool_func=run_exploit,
        args={"cve_id": cve_id, "target_ip": target_ip, "target_port": target_port,
              "module": module, "cvss_score": cvss_score},
        task_type=TaskType.CVE_EXPLOIT,
        priority=TaskPriority.HIGH,
        callback=callback
    )


def create_msf_check_task(
    executor: BackgroundExecutor,
    cve_ids: List[str],
    callback=None,
) -> str:
    from app.services.metasploit_client import build_msf_index

    def run_check(args):
        from app.core.state import app_state
        cve_list = args["cve_ids"]
        logger.info(f"[MSFCheck] Starting check for {len(cve_list)} CVEs")
        if app_state.msf_module_index is None and not app_state._msf_index_building:
            app_state._msf_index_building = True
            logger.info("[MSFCheck] Building module index (first run — one-time grep)…")
            try:
                app_state.msf_module_index = _run_async_in_thread(build_msf_index())
            finally:
                app_state._msf_index_building = False
        elif app_state._msf_index_building:
            logger.info("[MSFCheck] Index already building — waiting…")
            import time as _time
            for _ in range(120):
                if app_state.msf_module_index is not None:
                    break
                _time.sleep(0.5)
        else:
            logger.info(f"[MSFCheck] Using cached index ({len(app_state.msf_module_index)} entries)")
        index = app_state.msf_module_index or {}
        results = {cve_id: index.get(cve_id) for cve_id in cve_list}
        exploitable = sum(1 for v in results.values() if v is not None)
        logger.info(f"[MSFCheck] Done — {exploitable}/{len(results)} CVEs have exploit modules")
        app_state.msf_module_cache.update(results)
        return results

    unique = list(dict.fromkeys(cve_ids))  # deduplicate, preserve order
    return executor.submit_task(
        task_name=f"MSF Check: {len(unique)} CVEs",
        tool_func=run_check,
        args={"cve_ids": unique},
        task_type=TaskType.MSF_CHECK,
        priority=TaskPriority.LOW,
        callback=callback,
    )
