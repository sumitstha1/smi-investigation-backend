from rest_framework import serializers
from django.contrib.auth import get_user_model

from accounts.models import Role
from timeline.services import record_case_created

from .models import Case, CaseAuditLog


User = get_user_model()


class CaseSerializer(serializers.ModelSerializer):
    assigned = serializers.PrimaryKeyRelatedField(many=True, read_only=False, queryset=User.objects.all(), required=False)

    class Meta:
        model = Case
        fields = [
            "id",
            "case_number",
            "title",
            "description",
            "category",
            "priority",
            "status",
            "assigned",
            "created_by",
            "locked_by",
            "locked_at",
            "created_at",
            "updated_at",
            "is_archived",
        ]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

    def create(self, validated_data):
        assigned = validated_data.pop("assigned", [])
        user = self.context["request"].user if "request" in self.context else None
        created_by = validated_data.pop("created_by", None) or user
        case = Case.objects.create(created_by=created_by, **validated_data)
        if assigned:
            case.assigned.set(assigned)
        CaseAuditLog.objects.create(case=case, user=user, event="created", details={"case_number": case.case_number})
        record_case_created(case, user=user)
        return case

    def update(self, instance, validated_data):
        assigned = validated_data.pop("assigned", None)
        request = self.context.get("request")
        user = request.user if request else None

        # Prevent updates if locked by another user
        if instance.locked_by and instance.locked_by != user and user.role != "admin":
            raise serializers.ValidationError("Case is locked by another user")

        changed = {}
        # Only admins can change priority
        if "priority" in validated_data and getattr(user, "role", None) != Role.ADMIN:
            raise serializers.ValidationError({"priority": "Only admins can change priority"})

        for k, v in validated_data.items():
            setattr(instance, k, v)
            changed[k] = v
        instance.save()
        if assigned is not None:
            instance.assigned.set(assigned)
            changed["assigned"] = assigned

        CaseAuditLog.objects.create(case=instance, user=user, event="updated", details={"updated_fields": list(changed.keys())})
        return instance


class CaseAuditLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = CaseAuditLog
        fields = ["id", "case", "user", "event", "details", "timestamp"]
