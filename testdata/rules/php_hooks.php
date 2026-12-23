<?php
function save_webhook($url) {
    if (!preg_match('#^https?://#i', $url)) {  // want: SF001
        return false;
    }
    return file_get_contents($url);
}

function fetch_checked($url) {
    if (!is_public_host($url)) {
        return false;
    }
    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);
    return curl_exec($ch);  // want: SF002
}

function fetch_checked_no_redirect($url) {
    if (!is_public_host($url)) {
        return false;
    }
    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);
    return curl_exec($ch);
}

function read_avatar($avatar_url) {
    return file_get_contents($avatar_url);  // want: SF005
}

function read_theme($theme_dir) {
    return file_get_contents($theme_dir . '/metadata.json');
}

function mass_action($request) {
    if (!$this->isCsrfTokenValid('mass-action', $request->request->get('token'))) {
        throw new BadRequestHttpException('Bad CSRF token.');
    }
    $deny = $this->denyList;
    return $this->redirectToRoute('home');
}
