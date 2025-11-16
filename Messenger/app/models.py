from django.db import models
from django.contrib.auth.models import User


class Friends(models.Model):
    user = models.ForeignKey(User, related_name="owner", on_delete=models.CASCADE)
    friend_email = models.ForeignKey(User, related_name="friend", on_delete=models.CASCADE)

    class Meta:
        unique_together = ('user', 'friend_email')

    def __str__(self):
        return f"{self.user.username} - {self.friend_email.username}"


class Message(models.Model):
    sender = models.ForeignKey(User, on_delete=models.CASCADE, related_name='sent_messages')
    receiver = models.ForeignKey(User, on_delete=models.CASCADE, related_name='received_messages')
    ciphertext = models.TextField()
    timestamp = models.DateTimeField(auto_now_add=True)
    delivered = models.BooleanField(default=False)