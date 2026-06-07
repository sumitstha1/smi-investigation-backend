from django.shortcuts import get_object_or_404

from .models import Case


def create_case(user, data):
    # data is validated serializer data
    data["created_by"] = user
    case = Case.objects.create(**data)
    return case


def update_case(case_id, user, data):
    case = get_object_or_404(Case, pk=case_id)
    for k, v in data.items():
        setattr(case, k, v)
    case.save()
    return case


def archive_case(case_id, user):
    case = get_object_or_404(Case, pk=case_id)
    case.archive()
    return case


def assign_investigators(case_id, user, user_ids):
    case = get_object_or_404(Case, pk=case_id)
    case.assigned.set(user_ids)
    return case
