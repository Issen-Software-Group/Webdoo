# Part of Webdoo, based on Odoo. See LICENSE file for full copyright and licensing details.
"""Ajusta Webdoo y su Postgres a la CPU y la RAM disponibles, en cada arranque.

Respeta los límites del cgroup (contenedor o slice de systemd) y deja
``reserve_mb`` para el sistema y otras aplicaciones. Con Postgres propio,
le da una parte de la memoria; con Postgres externo, toda va a Webdoo.
"""
import os
from dataclasses import asdict, dataclass

MB = 1024 * 1024
WORKER_MB = 300          # memoria típica de un worker de Webdoo
MIN_WORKER_MB = 200
SITES_DIR = '/etc/webdoo'    # one folder per directly installed site


@dataclass
class Resources:
    cpus: float
    memory_mb: int


@dataclass
class Tuning:
    workers: int
    max_cron_threads: int
    limit_memory_soft: int
    limit_memory_hard: int
    limit_time_cpu: int
    limit_time_real: int
    db_maxconn: int
    pg_shared_buffers_mb: int
    pg_effective_cache_size_mb: int
    pg_work_mem_mb: int
    pg_maintenance_work_mem_mb: int
    pg_max_connections: int

    def to_dict(self):
        return asdict(self)


def _read(path):
    try:
        with open(path, encoding='utf-8') as f:
            return f.read().strip()
    except OSError:
        return None


def _own_cgroups():
    """Folders of this process's cgroup v2 and its parents.

    Inside a container it is only the root; under systemd, where a limit such as
    ``MemoryMax`` is set on the service or its slice, the root has none.
    """
    root = '/sys/fs/cgroup'
    for line in (_read('/proc/self/cgroup') or '').splitlines():
        if line.startswith('0::/'):
            path = line[3:].strip('/')
            while path and '..' not in path:
                yield f'{root}/{path}'
                path = path.rpartition('/')[0]
    yield root


def _sites():
    """Webdoo sites installed directly on this server (``deploy/install.sh``); 1 in a container."""
    try:
        return max(sum(entry.is_dir() for entry in os.scandir(SITES_DIR)), 1)
    except OSError:
        return 1


def detect():
    """CPU y RAM efectivas (límites de cgroup v2/v1 incluidos).

    Sites installed directly share the memory of the server: without a limit of
    its own, each one takes an equal part.
    """
    cpus = float(os.cpu_count() or 1)
    if hasattr(os, 'sched_getaffinity'):
        cpus = float(len(os.sched_getaffinity(0)))
    groups = list(_own_cgroups())
    for group in groups:
        quota = _read(f'{group}/cpu.max')
        if quota and not quota.startswith('max'):
            q, period = quota.split()
            cpus = min(cpus, int(q) / int(period))
    total = os.sysconf('SC_PAGE_SIZE') * os.sysconf('SC_PHYS_PAGES') // MB
    limits = [int(value) // MB
              for path in (*(f'{group}/memory.max' for group in groups), '/sys/fs/cgroup/memory/memory.limit_in_bytes')
              if (value := _read(path)) and value.isdigit()]
    if limits and min(limits) < total:
        total = min(limits)
    else:
        total //= _sites()
    return Resources(cpus=max(cpus, 0.5), memory_mb=int(total))


def compute(resources, reserve_mb=512, bundled_postgres=True):
    available = max(resources.memory_mb - reserve_mb, 512)
    pg_mb = int(available * 0.25) if bundled_postgres else 0
    web_mb = available - pg_mb
    by_cpu = int(resources.cpus * 2) + 1
    by_ram = max(web_mb // WORKER_MB - 1, 0)   # un worker de reserva para cron
    workers = max(min(by_cpu, by_ram), 0)
    if workers < 2:
        workers = 0     # modo hilos: equipos muy pequeños
    per_worker = max(web_mb // max(workers + 1, 1), MIN_WORKER_MB)
    cron = 1 if workers else 0
    max_conn = max((workers + cron) * 2 + 8, 16)
    return Tuning(
        workers=workers,
        max_cron_threads=cron if workers else 1,
        limit_memory_soft=per_worker * MB,
        limit_memory_hard=int(per_worker * 1.25) * MB,
        limit_time_cpu=120,
        limit_time_real=240,
        db_maxconn=max_conn,
        pg_shared_buffers_mb=max(pg_mb // 4, 32) if bundled_postgres else 0,
        pg_effective_cache_size_mb=max(int(pg_mb * 0.75), 64) if bundled_postgres else 0,
        pg_work_mem_mb=max(pg_mb // (max_conn * 3), 4) if bundled_postgres else 0,
        pg_maintenance_work_mem_mb=max(pg_mb // 16, 32) if bundled_postgres else 0,
        pg_max_connections=max_conn + 10,
    )


def odoo_options(tuning):
    """Líneas para el archivo de configuración de Webdoo."""
    keys = ('workers', 'max_cron_threads', 'limit_memory_soft', 'limit_memory_hard',
            'limit_time_cpu', 'limit_time_real', 'db_maxconn')
    return ''.join(f'{key} = {getattr(tuning, key)}\n' for key in keys)


def postgres_options(tuning):
    """Opciones para ``postgresql.auto.conf`` / ``-c`` del Postgres propio."""
    if not tuning.pg_shared_buffers_mb:
        return ''
    return (
        f"shared_buffers = '{tuning.pg_shared_buffers_mb}MB'\n"
        f"effective_cache_size = '{tuning.pg_effective_cache_size_mb}MB'\n"
        f"work_mem = '{tuning.pg_work_mem_mb}MB'\n"
        f"maintenance_work_mem = '{tuning.pg_maintenance_work_mem_mb}MB'\n"
        f"max_connections = {tuning.pg_max_connections}\n"
        # pg_dump and module updates lock hundreds of tables in one transaction.
        "max_locks_per_transaction = 256\n"
    )
