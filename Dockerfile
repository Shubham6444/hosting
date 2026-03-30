
# FROM ubuntu:22.04

# ENV DEBIAN_FRONTEND=noninteractive

# RUN apt update && apt install -y \
#     openssh-server sudo curl nano \
#     && apt clean

# RUN mkdir /var/run/sshd

# RUN ssh-keygen -A
# RUN echo "PermitRootLogin yes" >> /etc/ssh/sshd_config
# RUN echo "PasswordAuthentication yes" >> /etc/ssh/sshd_config

# EXPOSE 22

FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt update && apt install -y \
    openssh-server sudo curl nano nginx \
    && apt clean

RUN mkdir -p /var/run/sshd
RUN ssh-keygen -A

RUN echo "PermitRootLogin yes" >> /etc/ssh/sshd_config
RUN echo "PasswordAuthentication yes" >> /etc/ssh/sshd_config

# remove default nginx config
RUN rm -f /etc/nginx/sites-enabled/default

EXPOSE 22 80