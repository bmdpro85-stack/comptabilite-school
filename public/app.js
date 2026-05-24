document.addEventListener('DOMContentLoaded', () => {
    const studentSelect = document.querySelector('#payment-student');
    const amountInput = document.querySelector('#payment-amount');
    const payerInput = document.querySelector('input[name="payer_name"]');
    const classInput = document.querySelector('input[name="class_name"]');
    const descriptionInput = document.querySelector('input[name="description"]');
    const monthSelect = document.querySelector('select[name="paid_month"]');
    const typeInput = document.querySelector('[name="type"]');

    if (!amountInput) {
        return;
    }

    const feeForClass = (className) => {
        const fees = window.classFees || {};
        return Number(fees[className] || 0);
    };

    const applyAmount = () => {
        const selected = studentSelect ? studentSelect.selectedOptions[0] : null;
        const studentFee = selected ? Number(selected.dataset.fee || 0) : 0;
        const classFee = feeForClass(classInput ? classInput.value : '');
        const fee = studentFee || classFee;
        if (fee > 0 && amountInput.value.trim() === '') {
            amountInput.value = String(fee);
        }
    };

    const syncDescription = () => {
        if (!descriptionInput || descriptionInput.value.trim() !== '') {
            return;
        }
        const name = payerInput ? payerInput.value.trim() : '';
        const month = monthSelect ? monthSelect.value : '';
        const className = classInput ? classInput.value.trim() : '';
        const type = typeInput ? typeInput.value.trim() : 'Mensualite';
        if (name && month && className) {
            descriptionInput.value = `${name} ${type.toLowerCase()} ${month} ${className}`;
        }
    };

    if (studentSelect) {
        studentSelect.addEventListener('change', () => {
            const selected = studentSelect.selectedOptions[0];
            if (selected && selected.value !== '0') {
                if (payerInput) payerInput.value = selected.dataset.name || '';
                if (classInput) classInput.value = selected.dataset.class || '';
            }
            applyAmount();
            syncDescription();
        });
    }

    if (classInput) {
        classInput.addEventListener('input', applyAmount);
        classInput.addEventListener('change', applyAmount);
    }
    if (monthSelect) {
        monthSelect.addEventListener('change', syncDescription);
    }

    applyAmount();
});
