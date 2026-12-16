-- ============================================================================
-- 0006_ioc_scoring.sql — Desglose del scoring explicable (F4-08)
-- ============================================================================
-- El analista necesita ver por qué un IoC tiene un riesgo determinado. El
-- desglose completo se guarda como JSON junto al indicador; las columnas
-- anteriores se mantienen intactas para compatibilidad con la UI legada.
-- ============================================================================

ALTER TABLE iocs ADD COLUMN score_breakdown_json TEXT NOT NULL DEFAULT '{}';
