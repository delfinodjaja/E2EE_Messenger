from django.urls import path
from . import views

urlpatterns = [
    path('',views.auth_view),
    path('kongwa/', views.messenger_view, name='messenger'),
    path('kongwa/add-friend/', views.add_friend, name='add_friend'),
    path('send',views.send_message_view, name='send'),
    path('get-messages/', views.get_messages_view, name='get_messages'),
    path('message-stream/', views.message_stream, name='message_stream'),

]
