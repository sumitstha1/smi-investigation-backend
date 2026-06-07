from django.db import migrations


def create_triggers(apps, schema_editor):
    if schema_editor.connection.vendor != "postgresql":
        return

    statements = [
        """
        CREATE OR REPLACE FUNCTION evidence_block_immutable_change()
        RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'immutable row cannot be updated or deleted';
        END;
        $$ LANGUAGE plpgsql;
        """,
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_trigger WHERE tgname = 'evidence_hashrecord_immutable_trigger'
            ) THEN
                CREATE TRIGGER evidence_hashrecord_immutable_trigger
                BEFORE UPDATE OR DELETE ON evidence_hashrecord
                FOR EACH ROW EXECUTE FUNCTION evidence_block_immutable_change();
            END IF;
        END$$;
        """,
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_trigger WHERE tgname = 'evidence_auditlog_immutable_trigger'
            ) THEN
                CREATE TRIGGER evidence_auditlog_immutable_trigger
                BEFORE UPDATE OR DELETE ON evidence_evidenceauditlog
                FOR EACH ROW EXECUTE FUNCTION evidence_block_immutable_change();
            END IF;
        END$$;
        """,
    ]
    with schema_editor.connection.cursor() as cursor:
        for statement in statements:
            cursor.execute(statement)


def drop_triggers(apps, schema_editor):
    if schema_editor.connection.vendor != "postgresql":
        return

    statements = [
        "DROP TRIGGER IF EXISTS evidence_hashrecord_immutable_trigger ON evidence_hashrecord;",
        "DROP TRIGGER IF EXISTS evidence_auditlog_immutable_trigger ON evidence_evidenceauditlog;",
        "DROP FUNCTION IF EXISTS evidence_block_immutable_change();",
    ]
    with schema_editor.connection.cursor() as cursor:
        for statement in statements:
            cursor.execute(statement)


class Migration(migrations.Migration):

    dependencies = [
        ("evidence", "0003_evidenceauditlog"),
    ]

    operations = [
        migrations.RunPython(create_triggers, reverse_code=drop_triggers),
    ]