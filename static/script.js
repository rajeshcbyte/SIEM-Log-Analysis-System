const ctx = document.getElementById('threatChart');

if (ctx) {
    new Chart(ctx, {
        type: 'line',
        data: {
            labels: ['10:30', '10:35', '10:40'],
            datasets: [{
                label: 'Threat Events',
                data: [1, 2, 1],
                borderWidth: 2
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: true
        }
    });
}

setTimeout(() => {
    location.reload();
}, 5000);