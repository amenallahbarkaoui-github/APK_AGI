FROM python:3.11-slim

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    openjdk-21-jre-headless \
    wget \
    unzip \
    git \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# apktool 2.9.3: wrapper script pinned to the same tag as the jar
RUN wget -q https://raw.githubusercontent.com/iBotPeaches/Apktool/v2.9.3/scripts/linux/apktool -O /usr/local/bin/apktool \
    && chmod +x /usr/local/bin/apktool \
    && wget -q https://bitbucket.org/iBotPeaches/apktool/downloads/apktool_2.9.3.jar -O /usr/local/bin/apktool.jar

# Install JADX
RUN wget -q https://github.com/skylot/jadx/releases/download/v1.5.0/jadx-1.5.0.zip -O /tmp/jadx.zip \
    && unzip -q /tmp/jadx.zip -d /opt/jadx \
    && ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx \
    && rm /tmp/jadx.zip

# Install dex2jar (dex-tools 2.4). Keep scripts beside lib/ so the wrappers resolve jars.
RUN wget -q https://github.com/pxb1988/dex2jar/releases/download/v2.4/dex-tools-v2.4.zip -O /tmp/dex2jar.zip \
    && unzip -q /tmp/dex2jar.zip -d /tmp/dex2jar \
    && dir=$(find /tmp/dex2jar -mindepth 1 -maxdepth 1 -type d | head -n 1) \
    && mv "$dir" /opt/dex2jar \
    && chmod +x /opt/dex2jar/*.sh \
    && ln -sf d2j-dex2jar.sh /opt/dex2jar/d2j-dex2jar \
    && rm -rf /tmp/dex2jar /tmp/dex2jar.zip

# Install Android SDK build-tools (for apksigner)
ENV ANDROID_HOME=/opt/android-sdk
RUN mkdir -p ${ANDROID_HOME}/cmdline-tools \
    && wget -q https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip -O /tmp/tools.zip \
    && unzip -q /tmp/tools.zip -d ${ANDROID_HOME}/cmdline-tools \
    && mv ${ANDROID_HOME}/cmdline-tools/cmdline-tools ${ANDROID_HOME}/cmdline-tools/latest \
    && rm /tmp/tools.zip \
    && yes | ${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager --licenses > /dev/null 2>&1 \
    && ${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager "build-tools;34.0.0" > /dev/null 2>&1

ENV PATH="/opt/dex2jar:${ANDROID_HOME}/build-tools/34.0.0:${PATH}"

# Set up workdir
WORKDIR /app

# Copy project
COPY . /app

# Install Python package
RUN pip install --no-cache-dir -e .

# Create workspace directory
RUN mkdir -p /app/workspace
ENV WORKSPACE_ROOT=/app/workspace

# Entry point
ENTRYPOINT ["apk-agent"]
CMD ["--help"]
