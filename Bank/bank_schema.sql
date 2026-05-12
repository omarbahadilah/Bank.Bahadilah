USE bahadilah_bank;
GO

-- 1) عرض أعمدة جدول transactions
SELECT COLUMN_NAME, DATA_TYPE
FROM INFORMATION_SCHEMA.COLUMNS
WHERE TABLE_NAME = 'transactions';
GO

-- 2) مثال إدخال سجل إيداع
INSERT INTO transactions
(
    from_account_id,
    to_account_id,
    amount,
    currency,
    tx_type,
    status,
    note,
    ref_number,
    created_at
)
VALUES
(
    1,
    2,
    5000,
    'YER',
    'deposit',
    'completed',
    N'إيداع معتمد من الأدمن',
    'DEP-1001',
    GETDATE()
);
GO

-- 3) مثال إدخال سجل تحويل
INSERT INTO transactions
(
    from_account_id,
    to_account_id,
    amount,
    currency,
    tx_type,
    status,
    note,
    ref_number,
    created_at
)
VALUES
(
    2,
    3,
    2500,
    'SAR',
    'transfer',
    'completed',
    N'تحويل بين الحسابات',
    'TRX-1002',
    GETDATE()
);
GO

-- 4) عرض آخر المعاملات
SELECT TOP 20 *
FROM transactions
ORDER BY created_at DESC;
GO