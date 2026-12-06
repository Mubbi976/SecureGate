/**
 * SecureGate Client-Side UI Helper (CSP-Compliant, Zero Inline JS)
 */
document.addEventListener('DOMContentLoaded', () => {
    // Mobile sidebar toggle
    const sidebar = document.getElementById('sgSidebar');
    const toggleBtn = document.getElementById('sgSidebarToggle');
    if (sidebar && toggleBtn) {
        toggleBtn.addEventListener('click', () => {
            sidebar.classList.toggle('show');
        });
    }

    // Dynamic ABAC condition builder on policies.php
    const addCondBtn = document.getElementById('addConditionBtn');
    const condContainer = document.getElementById('conditionsContainer');
    if (addCondBtn && condContainer) {
        addCondBtn.addEventListener('click', () => {
            const firstRow = condContainer.querySelector('.condition-row');
            if (!firstRow) return;
            const clone = firstRow.cloneNode(true);
            clone.querySelectorAll('input').forEach(inp => { inp.value = ''; });
            const removeBtn = clone.querySelector('.remove-condition-btn');
            if (removeBtn) {
                removeBtn.classList.remove('d-none');
                removeBtn.addEventListener('click', () => clone.remove());
            }
            condContainer.appendChild(clone);
        });
        condContainer.querySelectorAll('.remove-condition-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                const row = e.currentTarget.closest('.condition-row');
                if (row && condContainer.querySelectorAll('.condition-row').length > 1) {
                    row.remove();
                }
            });
        });
    }

    // Confirm dangerous actions via data-confirm attribute
    document.querySelectorAll('[data-confirm]').forEach(el => {
        el.addEventListener('click', (e) => {
            const msg = el.getAttribute('data-confirm') || 'Are you sure?';
            if (!window.confirm(msg)) {
                e.preventDefault();
            }
        });
    });

    // Render Chart.js charts if present on Audit Dashboard
    if (typeof Chart !== 'undefined') {
        Chart.defaults.color = '#94a3b8';
        Chart.defaults.borderColor = '#283548';

        document.querySelectorAll('canvas[data-chart-type]').forEach(canvas => {
            const type = canvas.getAttribute('data-chart-type');
            const labels = JSON.parse(canvas.getAttribute('data-chart-labels') || '[]');
            const values = JSON.parse(canvas.getAttribute('data-chart-values') || '[]');
            const title = canvas.getAttribute('data-chart-title') || '';
            const colors = JSON.parse(canvas.getAttribute('data-chart-colors') || '["#10b981","#ef4444","#38bdf8","#f59e0b","#a855f7"]');

            new Chart(canvas.getContext('2d'), {
                type: type,
                data: {
                    labels: labels,
                    datasets: [{
                        label: title,
                        data: values,
                        backgroundColor: colors,
                        borderColor: '#0f172a',
                        borderWidth: type === 'doughnut' || type === 'pie' ? 2 : 1,
                        borderRadius: type === 'bar' ? 6 : 0,
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: {
                            display: type === 'doughnut' || type === 'pie',
                            position: 'bottom'
                        }
                    },
                    scales: (type === 'bar' || type === 'line') ? {
                        y: { beginAtZero: true, ticks: { precision: 0 } }
                    } : {}
                }
            });
        });
    }
});
