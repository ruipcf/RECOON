"""
Docker Manager Service
Manages training VM containers via the Docker socket.
"""

import os
import socket
import threading
import time
import yaml
from typing import Any, Dict, List, Optional, Set
from dataclasses import dataclass, field

from loguru import logger

import docker
from docker.errors import NotFound, APIError, BuildError, ImageNotFound


@dataclass
class VMDefinition:
    """Definition of a predefined training VM."""
    vm_id: str
    name: str
    description: str
    container_name: str
    category: str  # "custom", "owasp", "ctf"
    ports: List[str]
    image: Optional[str] = None
    environment: Dict[str, str] = field(default_factory=dict)
    compose_dir: Optional[str] = None
    needs_build: bool = False
    access_url: Optional[str] = None  # e.g. "http://localhost:8080/WebGoat"
    stdin_open: bool = False
    tty: bool = False
    command: Optional[str] = None


# Registry of all predefined VMs
VM_REGISTRY: Dict[str, VMDefinition] = {
    "webgoat": VMDefinition(
        vm_id="webgoat",
        name="WebGoat",
        description="OWASP WebGoat - deliberately insecure web application for learning web security",
        container_name="recoon-webgoat",
        category="owasp",
        image="webgoat/webgoat:latest",
        ports=["8080", "9090"],
        environment={"TZ": "UTC"},
        access_url="http://localhost:8080/WebGoat",
    ),
    "dvwa": VMDefinition(
        vm_id="dvwa",
        name="DVWA",
        description="Damn Vulnerable Web Application - PHP/MySQL web app for security testing",
        container_name="recoon-dvwa",
        category="owasp",
        image="vulnerables/web-dvwa:latest",
        ports=["80"],
        access_url="http://localhost:80",
    ),
    "juice_shop": VMDefinition(
        vm_id="juice_shop",
        name="OWASP Juice Shop",
        description="Modern insecure web application with 100+ hacking challenges",
        container_name="recoon-juice-shop",
        category="owasp",
        image="bkimminich/juice-shop:latest",
        ports=["13000:3000"],
        access_url="http://localhost:13000",
    ),
    "metasploitable2": VMDefinition(
        vm_id="metasploitable2",
        name="Metasploitable 2",
        description="Intentionally vulnerable Linux VM for Metasploit practice. Creds: msfadmin/msfadmin",
        container_name="recoon-metasploitable2",
        category="ctf",
        image="tleemcjr/metasploitable2:latest",
        ports=["2121:21", "2222:22", "2323:23", "2525:25", "18080:80", "1139:139", "4445:445", "13306:3306", "15432:5432"],
        access_url="http://localhost:18080",
        stdin_open=True,
        tty=True,
    ),
    "metasploitable3": VMDefinition(
        vm_id="metasploitable3",
        name="Metasploitable 3",
        description="Intentionally vulnerable Ubuntu 14.04 VM (WordPress, Drupal, SMB, FTP, MySQL). Creds: msfadmin/vagrant",
        container_name="recoon-metasploitable3",
        category="ctf",
        image="kirscht/metasploitable3-ub1404:latest",
        ports=["3121:21", "3222:22", "3080:80", "3445:445", "33306:3306", "38080:8080", "38181:8181"],
        environment={"PASS": "vagrant", "SSH": "yes", "SMB": "yes", "FTP": "yes", "HTTP": "yes"},
        access_url="http://localhost:3080",
        command="/entrypoint.sh",
        stdin_open=True,
        tty=True,
    ),
}


class DockerManager:
    """Manages Docker containers for training VMs."""

    NETWORK_NAME = "recoon_recoon-network"

    def __init__(self):
        self.client = docker.from_env()
        self._custom_vms: Dict[str, VMDefinition] = {}
        self._starting: Set[str] = set()  # vm_ids currently being started in background
        logger.info("DockerManager initialized")

    @staticmethod
    def _is_port_free(port: int) -> bool:
        """Check if a host port is available for binding."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(('0.0.0.0', port))  # nosec B104 — probing host port availability
                return True
            except OSError:
                return False

    @staticmethod
    def _build_port_bindings(ports: List[str]) -> Dict[str, int]:
        """Build Docker SDK port bindings, auto-incrementing host ports on conflicts."""
        bindings = {}
        used: set = set()
        for p in ports:
            if ":" in p:
                host_port_str, container_port = p.split(":", 1)
                host_port = int(host_port_str)
            else:
                host_port = int(p)
                container_port = p
            # Find a free port starting from the desired one
            original = host_port
            while not DockerManager._is_port_free(host_port) or host_port in used:
                host_port += 1
            if host_port != original:
                logger.warning(f"Port {original} in use — remapped to {host_port}")
            used.add(host_port)
            bindings[f"{container_port}/tcp"] = host_port
        return bindings

    def _get_network(self):
        """Get the recoon Docker network."""
        for name in [self.NETWORK_NAME, "recoon-network", "recoon_default"]:
            try:
                return self.client.networks.get(name)
            except NotFound:
                continue
        # Fallback: search all networks for one containing 'recoon'
        for net in self.client.networks.list():
            if "recoon" in net.name.lower():
                return net
        raise RuntimeError("Cannot find recoon Docker network")

    def get_container_ip(self, container_name: str) -> Optional[str]:
        """Get a container's IP address on the recoon network."""
        try:
            container = self.client.containers.get(container_name)
            networks = container.attrs["NetworkSettings"]["Networks"]
            # Prefer recoon network
            for net_name, net_config in networks.items():
                if "recoon" in net_name.lower():
                    return net_config.get("IPAddress")
            # Fallback to any IP
            for net_config in networks.values():
                ip = net_config.get("IPAddress")
                if ip:
                    return ip
        except Exception as e:
            logger.debug(f"Cannot get IP for {container_name}: {e}")
        return None

    def get_container_status(self, container_name: str) -> str:
        """Get container status: 'running', 'exited', 'not_found', 'error'."""
        try:
            container = self.client.containers.get(container_name)
            return container.status
        except NotFound:
            return "not_found"
        except Exception as e:
            logger.error(f"Error checking container {container_name}: {e}")
            return "error"

    def list_all_vms(self) -> List[Dict[str, Any]]:
        """List all predefined + custom VMs with current status."""
        result = []
        all_vms = {**VM_REGISTRY, **self._custom_vms}
        for vm_id, vm_def in all_vms.items():
            status = self.get_container_status(vm_def.container_name)
            is_running = status == "running"
            is_starting = vm_id in self._starting
            ip = self.get_container_ip(vm_def.container_name) if is_running else None
            result.append({
                "vm_id": vm_def.vm_id,
                "name": vm_def.name,
                "description": vm_def.description,
                "status": "running" if is_running else ("starting" if is_starting else "stopped"),
                "ip_address": ip,
                "ports": vm_def.ports,
                "container_name": vm_def.container_name,
                "category": vm_def.category,
                "image": vm_def.image,
                "access_url": vm_def.access_url,
            })
        return result

    def _image_exists_locally(self, image: str) -> bool:
        try:
            self.client.images.get(image)
            return True
        except ImageNotFound:
            return False

    def start_vm(self, vm_id: str) -> Dict[str, Any]:
        """Start a training VM."""
        vm_def = VM_REGISTRY.get(vm_id) or self._custom_vms.get(vm_id)
        if not vm_def:
            return {"vm_id": vm_id, "status": "error", "message": f"Unknown VM: {vm_id}"}

        current_status = self.get_container_status(vm_def.container_name)
        if current_status == "running":
            ip = self.get_container_ip(vm_def.container_name)
            return {"vm_id": vm_id, "status": "already_running", "message": "VM already running", "ip_address": ip}

        # If already being started in background, report that
        if vm_id in self._starting:
            return {"vm_id": vm_id, "status": "starting", "message": "Image pull in progress. VM will start shortly."}

        # If image is not cached locally the pull can take minutes — start in background
        needs_pull = vm_def.image and not self._image_exists_locally(vm_def.image)
        if needs_pull:
            self._starting.add(vm_id)

            def _bg():
                try:
                    if vm_def.compose_dir:
                        self._start_compose_vm(vm_def)
                    else:
                        self._start_image_vm(vm_def)
                except Exception as e:
                    logger.error(f"Background start failed for {vm_id}: {e}")
                finally:
                    self._starting.discard(vm_id)

            threading.Thread(target=_bg, daemon=True).start()
            return {"vm_id": vm_id, "status": "starting", "message": f"Pulling {vm_def.image} — VM will start shortly."}

        try:
            if vm_def.compose_dir:
                return self._start_compose_vm(vm_def)
            else:
                return self._start_image_vm(vm_def)
        except Exception as e:
            logger.error(f"Failed to start VM {vm_id}: {e}")
            return {"vm_id": vm_id, "status": "error", "message": str(e)}

    def _start_compose_vm(self, vm_def: VMDefinition) -> Dict[str, Any]:
        """Start a compose-based VM using Docker SDK (no docker-compose CLI needed)."""
        compose_path = os.path.join(vm_def.compose_dir, "docker-compose.yml")
        with open(compose_path, "r") as f:
            compose_config = yaml.safe_load(f)

        # Get the first service definition
        services = compose_config.get("services", {})
        svc_name = list(services.keys())[0]
        svc = services[svc_name]

        image_name = svc.get("image")
        container_name = svc.get("container_name", vm_def.container_name)
        env_list = svc.get("environment", [])
        environment = {}
        if isinstance(env_list, list):
            for item in env_list:
                k, _, v = item.partition("=")
                environment[k] = v
        elif isinstance(env_list, dict):
            environment = env_list

        # Check if container exists but is stopped - restart it
        try:
            existing = self.client.containers.get(container_name)
            if existing.status != "running":
                existing.start()
                # Connect to recoon network
                try:
                    network = self._get_network()
                    network.connect(existing)
                except Exception as net_err:
                    logger.warning(f"Could not attach {container_name} to recoon network: {net_err}")
                time.sleep(2)
                ip = self.get_container_ip(container_name)
                return {"vm_id": vm_def.vm_id, "status": "started", "message": f"{vm_def.name} restarted", "ip_address": ip}
        except NotFound:
            pass

        # Build image if needed
        if vm_def.needs_build and not image_name:
            build_path = vm_def.compose_dir
            tag = f"recoon-lab-{vm_def.vm_id}:latest"
            logger.info(f"Building image for {vm_def.name} from {build_path}...")
            self.client.images.build(path=build_path, tag=tag, rm=True)
            image_name = tag
        elif not image_name:
            raise RuntimeError(f"No image specified for VM {vm_def.vm_id}")

        # Create and start container on recoon network
        network = self._get_network()
        port_bindings = self._build_port_bindings(vm_def.ports)
        try:
            self.client.containers.run(
                image=image_name,
                name=container_name,
                detach=True,
                network=network.name,
                environment=environment,
                ports=port_bindings,
                restart_policy={"Name": "unless-stopped"},
            )
        except APIError as e:
            if e.response is not None and e.response.status_code == 409:
                logger.warning(f"409 conflict for {container_name} — recovering existing container")
                try:
                    existing = self.client.containers.get(container_name)
                    if existing.status != "running":
                        existing.start()
                        time.sleep(2)
                except Exception as inner:
                    logger.error(f"409 recovery failed: {inner}")
            else:
                raise
        time.sleep(3)
        ip = self.get_container_ip(container_name)
        return {"vm_id": vm_def.vm_id, "status": "started", "message": f"{vm_def.name} started", "ip_address": ip}

    def _start_image_vm(self, vm_def: VMDefinition) -> Dict[str, Any]:
        """Start an image-based VM directly."""
        # Check if container exists but is stopped
        try:
            container = self.client.containers.get(vm_def.container_name)
            if container.status != "running":
                container.start()
                time.sleep(2)
                ip = self.get_container_ip(vm_def.container_name)
                return {"vm_id": vm_def.vm_id, "status": "started", "message": f"{vm_def.name} restarted", "ip_address": ip}
        except NotFound:
            pass

        # Create new container on recoon network
        network = self._get_network()
        port_bindings = self._build_port_bindings(vm_def.ports)
        try:
            self.client.containers.run(
                image=vm_def.image,
                name=vm_def.container_name,
                detach=True,
                network=network.name,
                environment=vm_def.environment or {},
                ports=port_bindings,
                restart_policy={"Name": "unless-stopped"},
                stdin_open=vm_def.stdin_open,
                tty=vm_def.tty,
                command=vm_def.command,
            )
        except APIError as e:
            if e.response is not None and e.response.status_code == 409:
                # Container was created concurrently — get and start it
                logger.warning(f"409 conflict for {vm_def.container_name} — recovering existing container")
                try:
                    container = self.client.containers.get(vm_def.container_name)
                    if container.status != "running":
                        container.start()
                        time.sleep(2)
                except Exception as inner:
                    logger.error(f"409 recovery failed: {inner}")
            else:
                raise
        time.sleep(3)
        ip = self.get_container_ip(vm_def.container_name)
        return {"vm_id": vm_def.vm_id, "status": "started", "message": f"{vm_def.name} started", "ip_address": ip}

    def stop_vm(self, vm_id: str) -> Dict[str, Any]:
        """Stop a training VM."""
        vm_def = VM_REGISTRY.get(vm_id) or self._custom_vms.get(vm_id)
        if not vm_def:
            return {"vm_id": vm_id, "status": "error", "message": f"Unknown VM: {vm_id}"}

        try:
            container = self.client.containers.get(vm_def.container_name)
            container.stop(timeout=10)
            container.remove()
            return {"vm_id": vm_id, "status": "stopped", "message": f"{vm_def.name} stopped"}
        except NotFound:
            return {"vm_id": vm_id, "status": "stopped", "message": "VM was not running"}
        except Exception as e:
            logger.error(f"Failed to stop VM {vm_id}: {e}")
            return {"vm_id": vm_id, "status": "error", "message": str(e)}

    def delete_vm(self, vm_id: str) -> Dict[str, Any]:
        """Delete a custom VM — stops the container and removes it from the registry."""
        if vm_id in VM_REGISTRY:
            return {"vm_id": vm_id, "status": "error", "message": "Predefined VMs cannot be deleted"}
        vm_def = self._custom_vms.get(vm_id)
        if not vm_def:
            return {"vm_id": vm_id, "status": "error", "message": f"VM '{vm_id}' not found"}

        try:
            container = self.client.containers.get(vm_def.container_name)
            if container.status == "running":
                container.stop(timeout=10)
            container.remove()
        except NotFound:
            pass
        except Exception as e:
            logger.error(f"Error removing container for VM {vm_id}: {e}")
            return {"vm_id": vm_id, "status": "error", "message": str(e)}

        del self._custom_vms[vm_id]
        return {"vm_id": vm_id, "status": "deleted", "message": f"VM '{vm_def.name}' deleted"}

    def execute_command_in_kali(
        self, command: str, timeout: int = 60, container_name: str = "recoon-kali"
    ) -> Dict[str, Any]:
        """Execute a raw shell command in the Kali container."""
        start_time = time.time()
        try:
            container = self.client.containers.get(container_name)
            exec_result = container.exec_run(
                cmd=["bash", "-c", command],
                stdout=True,
                stderr=True,
                demux=True,
            )
            elapsed = time.time() - start_time
            stdout = exec_result.output[0].decode("utf-8", errors="replace") if exec_result.output[0] else ""
            stderr = exec_result.output[1].decode("utf-8", errors="replace") if exec_result.output[1] else ""
            output = stdout + ("\n" + stderr if stderr else "")
            return {
                "command": command,
                "output": output.strip(),
                "exit_code": exec_result.exit_code,
                "execution_time": round(elapsed, 2),
            }
        except NotFound:
            elapsed = time.time() - start_time
            return {
                "command": command,
                "output": "Error: Kali container not found. Make sure recoon-kali is running.",
                "exit_code": -1,
                "execution_time": round(elapsed, 2),
            }
        except Exception as e:
            elapsed = time.time() - start_time
            return {
                "command": command,
                "output": f"Error: {str(e)}",
                "exit_code": -1,
                "execution_time": round(elapsed, 2),
            }

    def create_custom_vm(
        self, name: str, base_image: str, services: List[str],
        ports: List[int], vulnerabilities: List[str]
    ) -> Dict[str, Any]:
        """Create and start a custom VM."""
        vm_id = name.lower().replace(" ", "_").replace("-", "_")
        container_name = f"recoon-custom-{vm_id}"

        vm_def = VMDefinition(
            vm_id=vm_id,
            name=name,
            description=f"Custom VM: {', '.join(services or vulnerabilities)}",
            container_name=container_name,
            category="custom",
            ports=[str(p) for p in ports],
            image=base_image,
        )
        self._custom_vms[vm_id] = vm_def

        # Generate docker config string
        ports_str = "\n".join(f'      - "{p}:{p}"' for p in vm_def.ports)
        docker_config = f"""services:
  {vm_id}:
    image: {base_image}
    container_name: {container_name}
    ports:
{ports_str}
    restart: unless-stopped
    # Services: {', '.join(services)}
    # Vulnerabilities: {', '.join(vulnerabilities)}
"""

        # Start the container
        try:
            result = self._start_image_vm(vm_def)
            return {
                "vm_id": vm_id,
                "status": result.get("status", "error"),
                "message": result.get("message", ""),
                "docker_config": docker_config,
                "ip_address": result.get("ip_address"),
            }
        except Exception as e:
            return {
                "vm_id": vm_id,
                "status": "error",
                "message": str(e),
                "docker_config": docker_config,
                "ip_address": None,
            }
