# API Endpoint Inventory

## Application
SecureDocs — Document Management Application

## Source
OpenAPI specification: `/v3/api-docs`

## Documented API Operations

### Authentication
| Method | Endpoint | Operation |
|---|---|---|
| POST | `/api/auth/login` | User authentication |
| POST | `/api/auth/register` | User registration |

### User Resource Management
| Method | Endpoint | Operation |
|---|---|---|
| GET | `/api/resources` | List resources |
| POST | `/api/resources` | Upload resource |
| GET | `/api/resources/{id}` | Retrieve resource |
| PUT | `/api/resources/{id}` | Update resource |
| DELETE | `/api/resources/{id}` | Delete resource |
| GET | `/api/resources/{id}/file` | Download resource file |

### Administration
| Method | Endpoint | Operation |
|---|---|---|
| GET | `/api/admin/resources` | List all resources |
| DELETE | `/api/admin/resources/{id}` | Delete resource |
| GET | `/api/admin/stats` | Retrieve statistics |
| GET | `/api/admin/users` | List users |

## Preliminary Observations

- 12 documented API operations were identified.
- Authentication endpoints use POST.
- Resource management supports CRUD operations.
- File downloads have a dedicated endpoint.
- Administrative operations are grouped under `/api/admin`.
- Access control, ownership verification and role enforcement require further testing.

## Important Note

This inventory is based on the OpenAPI specification. It does not independently confirm that every documented operation is accessible or correctly protected at runtime.