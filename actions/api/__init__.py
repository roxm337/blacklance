"""API attack actions — GraphQL introspection/suggestions and gRPC reflection."""

from . import graphql  # noqa: F401  (registers api.graphql.introspect + api.graphql.field_suggest)
from . import grpc  # noqa: F401  (registers api.grpc.reflect)
