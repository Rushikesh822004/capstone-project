from django.urls import path
from . import views

urlpatterns = [
    path('', views.home, name='home'),
    path('register/', views.register, name='register'),
    path('login/', views.user_login, name='login'),
    path('logout/', views.user_logout, name='logout'),
    path('dashboard/', views.dashboard, name='dashboard'),
    path('snippet/add/', views.add_snippet, name='add_snippet'),
    path('snippet/<int:pk>/', views.view_snippet, name='view_snippet'),
    path('snippet/<int:pk>/edit/', views.edit_snippet, name='edit_snippet'),
    path('snippet/<int:pk>/delete/', views.delete_snippet, name='delete_snippet'),
    path('snippet/<int:pk>/download/', views.download_snippet, name='download_snippet'),
    path('share/<uuid:token>/', views.share_snippet, name='share_snippet'),
]
