-- A built-in vulnerability policy, on by default: kernel header packages are
-- not the running kernel. Debian (and Ubuntu) file every kernel CVE against
-- every binary package built from the kernel source, so a slim image's
-- linux-libc-dev, which only carries the headers libc is compiled against,
-- reports thousands of kernel CVEs (about 10k in python:3.11-slim) that no
-- container can be affected by: a container runs the host's kernel (and on a
-- VM the kernel package itself, linux-image-* / kernel, still reports them). Grype
-- ignores the same packages by default; Trivy doesn't.
--
-- It is an ordinary policy (Settings -> Vulnerability policies): turning it
-- off, or deleting it, reopens exactly the findings it set and nothing a
-- person decided since. A GitOps bundle that doesn't list it removes it like
-- any other policy. Seeded once here, never recreated, so an admin's choice
-- to delete it sticks.
INSERT INTO vuln_policies (name, description, enabled, condition, priority,
                           analysis_state, analysis_justification, analysis_details, scope, mode, created_by)
VALUES (
    'Kernel headers are not the running kernel',
    'Built-in. Marks kernel CVEs reported against OS kernel header packages (linux-libc-dev, linux-headers-*, kernel-headers) as not affected: they hold the headers programs are compiled against, not kernel code, a container runs its host''s kernel, and a VM''s own kernel package still reports them. Turn it off to see them again.',
    true,
    $cel$(component.name in ["linux-libc-dev", "kernel-headers"] || component.name.startsWith("linux-headers"))
        && (component.purl == "" || component.purl.matches("^pkg:(deb|apk|rpm)/"))$cel$,
    0,
    'not_affected',
    'code_not_present',
    'Kernel header package: it carries no kernel code, and a container runs its host''s kernel.',
    'global',
    'apply',
    'system'
)
ON CONFLICT (name) DO NOTHING;
